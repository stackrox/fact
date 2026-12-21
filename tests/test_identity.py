"""Integration tests for K8s identity propagation via container exec.

Fact captures K8s identity (username + uid) from STACKROX_USER_NAME and
STACKROX_USER_UID env vars at exec time via BPF. Identity is stored in
task_storage (only when entering a new cgroup), fork propagates it, and
events carry it in ProcessSignal.k8s_info.

BPF seeding requires a cgroup boundary: the exec must run as a container
task entering from a different cgroup than fact's container, so tests use
test_container.exec_run (like test_file_open.test_overlay). Doing file ops
on the host (monitored_dir + touch) would remain in fact's cgroup and
never trigger fact_store_identity.
"""

from __future__ import annotations

import docker.models.containers
import pytest

from event import Event, EventType, Process
from server import EventServer
from utils import get_metric_value

from collections import OrderedDict


# mark allows us to skip these tests when --user-correlation isn't set
pytestmark = pytest.mark.user_correlation

TEST_USER = 'testuser'
TEST_UID = 'abc-123-def-456'

# Second identity for overwrite protection test.
OTHER_USER = 'otheruser'
OTHER_UID = 'other-uid-999'


def _expected_touch_in_container(
    container: docker.models.containers.Container,
    path: str,
    username: str = TEST_USER,
    k8s_uid: str | None = TEST_UID,
) -> Process:
    return Process.in_container(
        exe_path='/usr/bin/touch',
        args=f'touch {path}',
        name='touch',
        container_id=container.id[:12],  # type: ignore[union-attr]
        username=username,
        k8s_uid=k8s_uid,
    )


@pytest.fixture
def seeded_container(
    docker_client: docker.DockerClient,
    monitored_dir: str,
    test_container_image: str,
):
    container = docker_client.containers.run(
        test_container_image,
        detach=True,
        tty=True,
        name='identity-container',
        volumes={monitored_dir: {'bind': '/monitored', 'mode': 'z'}},
        environment={
            'STACKROX_USER_NAME': TEST_USER,
            'STACKROX_USER_UID': TEST_UID,
        },
    )

    container.exec_run('mkdir /container-dir')

    yield container
    container.stop(timeout=1)
    container.remove()


def test_identity_seeded(
    test_container: docker.models.containers.Container,
    server: EventServer,
):
    """Container exec with STACKROX_USER_* set should carry identity."""
    assert test_container.id is not None
    fut = '/container-dir/seeded.txt'

    # identity must be in the exec's initial env (cgroup-entry boundary),
    # not via an in-container `env` wrapper which stays in the same cgroup.
    test_container.exec_run(
        f'touch {fut}',
        environment={
            'STACKROX_USER_NAME': TEST_USER,
            'STACKROX_USER_UID': TEST_UID,
        },
    )

    expected = Event(
        process=_expected_touch_in_container(test_container, fut),
        event_type=EventType.CREATION,
        file=fut,
        host_path='',
    )
    server.wait_events([expected])


def test_identity_seeded_from_container_start(
    docker_client: docker.DockerClient,
    server: EventServer,
    seeded_container: docker.models.containers.Container,
):
    """Container with pre-set environment identity must be seeded"""
    assert seeded_container.id is not None
    fut = '/container-dir/seeded.txt'

    seeded_container.exec_run(
        f'touch {fut}',
    )

    expected = Event(
        process=_expected_touch_in_container(seeded_container, fut),
        event_type=EventType.CREATION,
        file=fut,
        host_path='',
    )
    server.wait_events([expected])


def test_identity_not_seeded(
    test_container: docker.models.containers.Container,
    server: EventServer,
):
    """Container exec without identity env vars should not carry k8s_uid."""
    assert test_container.id is not None
    fut = '/container-dir/not_seeded.txt'

    test_container.exec_run(f'touch {fut}')

    # No k8s identity; username is whatever the container uid 0 maps to.
    expected = Event(
        process=_expected_touch_in_container(
            test_container, fut, username='root', k8s_uid=None
        ),
        event_type=EventType.CREATION,
        file=fut,
        host_path='',
    )
    server.wait_events([expected])


def test_identity_fork_propagation(
    test_container: docker.models.containers.Container,
    server: EventServer,
):
    """Child forked from seeded parent in container should inherit identity."""
    assert test_container.id is not None
    fut = '/container-dir/fork_prop.txt'

    # Bash process has the identity env, and it should be inherited to the child
    # touch via BPF fork hook. The fork must happen in the seeded cgroup.
    test_container.exec_run(
        f"bash -c 'touch {fut} & wait'",
        environment={
            'STACKROX_USER_NAME': TEST_USER,
            'STACKROX_USER_UID': TEST_UID,
        },
    )

    expected = [
        Event(
            process=_expected_touch_in_container(test_container, fut),
            event_type=EventType.CREATION,
            file=fut,
            host_path='',
        )
    ]
    server.wait_events(expected)


def test_identity_survives_exec(
    test_container: docker.models.containers.Container,
    server: EventServer,
):
    """
    Identity should survive a second exec in the same cgroup.

    Seeded parent execs a child that no longer has STACKROX vars; BPF
    preserves the launching identity for intra-cgroup execs so the child's
    file event still carries the original identity.
    """
    assert test_container.id is not None
    fut = '/container-dir/survives_exec.txt'

    # Seeded exec runs bash that then does an intra-cgroup touch without
    # the STACKROX vars; BPF preserves the launching identity for
    # intra-cgroup execs, so the touch still carries the original identity.
    test_container.exec_run(
        f"bash -c 'env -u STACKROX_USER_NAME -u STACKROX_USER_UID touch {fut}'",
        environment={
            'STACKROX_USER_NAME': TEST_USER,
            'STACKROX_USER_UID': TEST_UID,
        },
    )

    expected = Event(
        process=_expected_touch_in_container(test_container, fut),
        event_type=EventType.CREATION,
        file=fut,
        host_path='',
    )
    server.wait_events([expected])


def test_identity_partial_env_not_seeded(
    test_container: docker.models.containers.Container,
    server: EventServer,
):
    """Only one of the two env vars should not seed identity."""
    assert test_container.id is not None

    fut1 = '/container-dir/partial1.txt'
    test_container.exec_run(
        f'touch {fut1}',
        environment={'STACKROX_USER_NAME': TEST_USER},
    )
    expected1 = Event(
        process=_expected_touch_in_container(
            test_container, fut1, username='root', k8s_uid=None
        ),
        event_type=EventType.CREATION,
        file=fut1,
        host_path='',
    )
    server.wait_events([expected1])

    fut2 = '/container-dir/partial2.txt'
    test_container.exec_run(
        f'touch {fut2}',
        environment={'STACKROX_USER_UID': TEST_UID},
    )
    expected2 = Event(
        process=_expected_touch_in_container(
            test_container, fut2, username='root', k8s_uid=None
        ),
        event_type=EventType.CREATION,
        file=fut2,
        host_path='',
    )
    server.wait_events([expected2])


def test_identity_empty_values_not_seeded(
    test_container: docker.models.containers.Container,
    server: EventServer,
):
    """Empty STACKROX_USER_* values should not seed identity."""
    assert test_container.id is not None
    fut = '/container-dir/empty.txt'

    test_container.exec_run(
        f'touch {fut}',
        environment={'STACKROX_USER_NAME': '', 'STACKROX_USER_UID': ''},
    )

    expected = Event(
        process=_expected_touch_in_container(
            test_container, fut, username='root', k8s_uid=None
        ),
        event_type=EventType.CREATION,
        file=fut,
        host_path='',
    )
    server.wait_events([expected])


def test_identity_overwrite_protection(
    test_container: docker.models.containers.Container,
    server: EventServer,
):
    """Once seeded, intra-cgroup execs must not overwrite identity.

    BPF preserves the launching identity: a second exec with different
    STACKROX_USER_* vars in the same cgroup must not replace the stored
    identity.
    """
    assert test_container.id is not None
    fut = '/container-dir/overwrite.txt'

    # Seeded cgroup entry, then an intra-cgroup touch that tries to
    # present different STACKROX vars on a new exec — BPF must keep the
    # launching identity and ignore the second seeding.
    test_container.exec_run(
        f"bash -c 'STACKROX_USER_NAME={OTHER_USER} "
        f"STACKROX_USER_UID={OTHER_UID} touch {fut}'",
        environment={
            'STACKROX_USER_NAME': TEST_USER,
            'STACKROX_USER_UID': TEST_UID,
        },
    )

    expected = Event(
        process=_expected_touch_in_container(test_container, fut),
        event_type=EventType.CREATION,
        file=fut,
        host_path='',
    )
    server.wait_events([expected])


def test_successful_env_scanning(
    test_container: docker.models.containers.Container,
    server: EventServer,
):
    env_test_file = '/container-dir/env-scan.txt'

    # Test cases for situations where a successful scan is expected.
    # ordered dicts are used to ensure environment layout where appropriate
    test_cases = (
        {
            # testing env var truncation
            'env': {
                'STACKROX_USER_NAME': 'A' * 256,
                'STACKROX_USER_UID': 'B' * 128,
            },
            'username': 'A' * 127,
            'uid': 'B' * 63,
        },
        {
            'env': OrderedDict(
                [
                    # position STACKROX_USER_NAME over a page boundary
                    ('PAGE_BUFFER', 'A' * (4096 - 20)),
                    ('STACKROX_USER_NAME', TEST_USER),
                    ('STACKROX_USER_UID', TEST_UID),
                ]
            ),
        },
        {
            'env': OrderedDict(
                [
                    # position STACKROX_USER_NAME over a scan boundary
                    ('SCAN_BUFFER', 'A' * (512 - 20)),
                    ('STACKROX_USER_NAME', TEST_USER),
                    ('STACKROX_USER_UID', TEST_UID),
                ]
            ),
        },
        {
            'env': OrderedDict(
                [
                    # position STACKROX_USER_NAME on a scan boundary
                    ('SCAN_BUFFER', 'A' * 512),
                    ('STACKROX_USER_NAME', TEST_USER),
                    ('STACKROX_USER_UID', TEST_UID),
                ]
            ),
        },
        {
            'env': OrderedDict(
                [
                    # position STACKROX_USER_NAME at a scan boundary
                    ('SCAN_BUFFER', 'A' * 511),
                    ('STACKROX_USER_NAME', TEST_USER),
                    ('STACKROX_USER_UID', TEST_UID),
                ]
            ),
        },
        {
            'env': {
                'STACKROX_USER_NAME': 'contains=equals',
                'STACKROX_USER_UID': 'contains=equals',
            },
            'username': 'contains=equals',
            'uid': 'contains=equals',
        },
        {
            'env': OrderedDict(
                [
                    ('LONG_ONE', 'A' * 1024),
                    ('LONG_TWO', 'B' * 1024),
                    ('STACKROX_USER_NAME', TEST_USER),
                    ('STACKROX_USER_UID', TEST_UID),
                ]
            )
        },
        {
            # env size > 16K
            'env': OrderedDict(
                [
                    ('HUGE_ONE', 'A' * 8196),
                    ('STACKROX_USER_NAME', TEST_USER),
                    ('STACKROX_USER_UID', TEST_UID),
                    ('HUGE_TWO', 'B' * 8196),
                ]
            ),
        },
    )

    def construct_command(env, file):
        """
        We need to guarantee env order and layout, which we can't do if we pass
        the vars to the container.exec_run function (docker works, podman doesn't)

        By using env -i we can guarantee the layout to verify env scanning behavior
        and edge cases.
        """
        cmd_str = ['env', '-i']
        for k, v in env.items():
            cmd_str.append(f'{k}={v}')

        cmd_str.extend(['touch', file])
        return ' '.join(cmd_str)

    expected = [
        Event(
            process=_expected_touch_in_container(
                test_container,
                env_test_file + str(i),
                tc.get('username', TEST_USER),
                tc.get('uid', TEST_UID),
            ),
            event_type=EventType.CREATION,
            file=env_test_file + str(i),
            host_path='',
        )
        for i, tc in enumerate(test_cases)
    ]

    for i, tc in enumerate(test_cases):
        assert test_container.exec_run(
            construct_command(tc['env'], env_test_file + str(i))
        )

    server.wait_events(expected)
