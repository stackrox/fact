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

TEST_USER = 'testuser'
TEST_UID = 'abc-123-def-456'

# Second identity for overwrite protection test.
OTHER_USER = 'otheruser'
OTHER_UID = 'other-uid-999'


def _is_identity_supported(fact_config: tuple[dict, str]) -> bool:
    """Return True if the running fact build has the identity hook.

    Identity programs are gated on --features=user-correlation (BPF
    FACT_USER_CORRELATION + Rust cfg) and register the kernel metric
    `stackrox_fact_kernel_identity_events`. If that family is absent the
    image was built without the feature and we should skip.
    """
    return (
        get_metric_value(fact_config, 'stackrox_fact_kernel_identity_events')
        is not None
        or get_metric_value(
            fact_config, 'stackrox_fact_kernel_identity_fork_events'
        )
        is not None
    )


def _expected_touch_in_container(
    container: docker.models.containers.Container,
    path: str,
    username: str,
    k8s_uid: str | None,
) -> Process:
    return Process.in_container(
        exe_path='/usr/bin/touch',
        args=f'touch {path}',
        name='touch',
        container_id=container.id[:12],  # type: ignore[union-attr]
        username=username,
        k8s_uid=k8s_uid,
    )


def test_identity_seeded(
    test_container: docker.models.containers.Container,
    server: EventServer,
    fact_config: tuple[dict, str],
):
    """Container exec with STACKROX_USER_* set should carry identity."""
    if not _is_identity_supported(fact_config):
        pytest.skip(
            'identity BPF hook not available (no stackrox_fact_identity metric)'
        )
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
        process=_expected_touch_in_container(
            test_container, fut, username=TEST_USER, k8s_uid=TEST_UID
        ),
        event_type=EventType.CREATION,
        file=fut,
        host_path='',
    )
    server.wait_events([expected])


def test_identity_not_seeded(
    test_container: docker.models.containers.Container,
    server: EventServer,
    fact_config: tuple[dict, str],
):
    """Container exec without identity env vars should not carry k8s_uid."""
    if not _is_identity_supported(fact_config):
        pytest.skip(
            'identity BPF hook not available (no stackrox_fact_identity metric)'
        )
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
    fact_config: tuple[dict, str],
):
    """Child forked from seeded parent in container should inherit identity."""
    if not _is_identity_supported(fact_config):
        pytest.skip(
            'identity BPF hook not available (no stackrox_fact_identity metric)'
        )
    assert test_container.id is not None
    fut = '/container-dir/fork_prop.txt'

    # Bash process has the identity env, and it should be inherited to the child
    # echo via BPF fork hook. The fork must happen in the seeded cgroup.
    test_container.exec_run(
        f"bash -c 'echo hi > {fut} & wait'",
        environment={
            'STACKROX_USER_NAME': TEST_USER,
            'STACKROX_USER_UID': TEST_UID,
        },
    )

    expected = Event(
        process=Process.in_container(
            exe_path='/usr/bin/bash',
            args=f"bash -c 'echo hi > {fut} & wait'",
            name='bash',
            container_id=test_container.id[:12],  # type: ignore[union-attr]
            username=TEST_USER,
            k8s_uid=TEST_UID,
        ),
        event_type=EventType.CREATION,
        file=fut,
        host_path='',
    )
    server.wait_events([expected])


def test_identity_survives_exec(
    test_container: docker.models.containers.Container,
    server: EventServer,
    fact_config: tuple[dict, str],
):
    """Identity should survive a second exec in the same cgroup.

    Seeded parent execs a child that no longer has STACKROX vars; BPF
    preserves the launching identity for intra-cgroup execs so the child's
    file event still carries the original identity.
    """
    if not _is_identity_supported(fact_config):
        pytest.skip(
            'identity BPF hook not available (no stackrox_fact_identity metric)'
        )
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
        process=_expected_touch_in_container(
            test_container, fut, username=TEST_USER, k8s_uid=TEST_UID
        ),
        event_type=EventType.CREATION,
        file=fut,
        host_path='',
    )
    server.wait_events([expected])


def test_identity_partial_env_not_seeded(
    test_container: docker.models.containers.Container,
    server: EventServer,
    fact_config: tuple[dict, str],
):
    """Only one of the two env vars should not seed identity."""
    if not _is_identity_supported(fact_config):
        pytest.skip(
            'identity BPF hook not available (no stackrox_fact_identity metric)'
        )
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
    fact_config: tuple[dict, str],
):
    """Once seeded, intra-cgroup execs must not overwrite identity.

    BPF preserves the launching identity: a second exec with different
    STACKROX_USER_* vars in the same cgroup must not replace the stored
    identity.
    """
    if not _is_identity_supported(fact_config):
        pytest.skip(
            'identity BPF hook not available (no stackrox_fact_identity metric)'
        )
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
        process=_expected_touch_in_container(
            test_container, fut, username=TEST_USER, k8s_uid=TEST_UID
        ),
        event_type=EventType.CREATION,
        file=fut,
        host_path='',
    )
    server.wait_events([expected])
