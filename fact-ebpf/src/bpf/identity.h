#pragma once

// clang-format off
#include "vmlinux.h"

#include "maps.h"
#include "types.h"
#include "util.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
// clang-format on

// Most of the user correlation is here, including maps. Primarily this is to
// avoid spreading the feature across lots of files. Can be spread out if this
// becomes an always-enabled feature.
#ifdef FACT_USER_CORRELATION

// TODO(ROX-40378): make env vars configurable.
#  define IDENTITY_NAME_PREFIX "STACKROX_USER_NAME="
#  define IDENTITY_UID_PREFIX "STACKROX_USER_UID="
#  define IDENTITY_NAME_PREFIX_LEN (sizeof(IDENTITY_NAME_PREFIX) - 1)
#  define IDENTITY_UID_PREFIX_LEN (sizeof(IDENTITY_UID_PREFIX) - 1)

#  define IDENTITY_PAGE_SIZE 4096
#  define IDENTITY_MAX_PAGES 4
#  define IDENTITY_MAX_STRINGS 256
#  define IDENTITY_MAX_ENV_SIZE (IDENTITY_PAGE_SIZE * IDENTITY_MAX_PAGES)

__always_inline static void identity_clear(identity_t* identity) {
  identity->username[0] = '\0';
  identity->uid[0] = '\0';
}

__always_inline static bool identity_is_empty(identity_t* identity) {
  return identity->username[0] == '\0' && identity->uid[0] == '\0';
}

// Returns true if the task entered a new cgroup at exec.
//
// Prevents intra-cgroup execs from forging identity. Fails closed.
__always_inline static bool identity_needs_scan(
    struct task_struct* task,
    struct task_identity_value_t* id_value) {
  // Creator cgroup is recorded at fork and survives reparenting
  // (parent exit rewrites real_parent to the reaper in a different
  // cgroup without the child moving). A differing current
  // parent alone is not trusted for pre-existing tasks.
  if (id_value == NULL || id_value->creator_cgroup == 0) {
    return false;
  }

  struct cgroup* own_cgroup = task_memory_cgroup(task);
  if (own_cgroup == NULL) {
    return false;
  }

  if (id_value->creator_cgroup != (uint64_t)own_cgroup || id_value->creator_is_newcomer) {
    return identity_is_empty(&id_value->identity);
  }

  return false;
}

// Transfers the creator cgroup from parent to child.
__always_inline static void identity_record_creator(struct task_struct* child, struct task_struct* parent,
                                                    struct metrics_by_hook_t* metrics) {
  uint64_t parent_cgroup = (uint64_t)task_memory_cgroup(parent);
  if (parent_cgroup == 0) {
    return;
  }
  struct task_identity_value_t* storage =
      bpf_task_storage_get(&task_identity, child, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
  if (storage == NULL) {
    metrics->error++;
    return;
  }
  storage->creator_cgroup = parent_cgroup;

  struct task_identity_value_t* parent_storage = bpf_task_storage_get(&task_identity, parent, 0, 0);
  storage->creator_is_newcomer = parent_storage != NULL && parent_storage->creator_cgroup != 0 &&
                                 parent_storage->creator_cgroup != parent_cgroup;
}

__always_inline static bool identity_scan_done(const struct identity_scan_t* scan) {
  return scan->found_username && scan->found_uid;
}

__always_inline static bool identity_try_match_single(
    char* buf,
    uint32_t buf_max,
    char* prefix,
    uint32_t prefix_len,
    struct identity_scan_t* scan,
    uint32_t len) {
  // if the string has the prefix
  if (len >= prefix_len && bpf_strncmp(scan->buf, prefix_len, prefix) == 0) {
    // and it's not empty
    if (len > prefix_len && scan->buf[prefix_len] != '\0') {
      // record the value
      bpf_probe_read_str(buf, buf_max, &(scan->buf[prefix_len]));
      return true;
    }
  }
  return false;
}

// Attempt to match the username and uid prefixes against the given string
// copies them into the per-task identity
__always_inline static void identity_try_match_env(identity_t* identity,
                                                   struct identity_scan_t* scan,
                                                   uint32_t len) {
  if (!scan->found_username) {
    if (identity_try_match_single(
            identity->username,
            IDENTITY_USERNAME_MAX,
            IDENTITY_NAME_PREFIX,
            IDENTITY_NAME_PREFIX_LEN,
            scan, len)) {
      scan->found_username = true;
    }
  }
  if (!scan->found_uid) {
    if (identity_try_match_single(
            identity->uid,
            IDENTITY_UID_MAX,
            IDENTITY_UID_PREFIX,
            IDENTITY_UID_PREFIX_LEN,
            scan, len)) {
      scan->found_uid = true;
    }
  }
}

// Resolve the scan's offset to an env address, with verifier-appeasing bounds checks
__always_inline static bool identity_resolve_str_addr(const struct identity_scan_t* scan,
                                                      unsigned long env_len,
                                                      unsigned long* out_addr) {
  uint32_t off = scan->off;
  if (off >= env_len) {
    return false;
  }
  unsigned long addr = scan->env_start + off;
  if (addr >= scan->env_end) {
    return false;
  }
  *out_addr = addr;
  return true;
}

// Advance the scan to the next string, with verifier-appeasing bounds checks.
// len includes the terminating NUL (bpf_probe_read_user_str semantics), so
// adv = len moves to the next NUL-separated entry.
__always_inline static bool identity_advance(struct identity_scan_t* scan, uint32_t len,
                                             unsigned long env_len) {
  uint32_t off = scan->off;
  uint32_t adv = len;
  if (adv == 0) {
    return true;
  }
  if (off + adv > env_len) {
    scan->off = env_len;
    return true;
  }
  scan->off = off + adv;
  return false;
}

struct identity_loop_ctx {
  struct identity_scan_t* scan;
  struct identity_t* identity;
};

// Scan env one string at a time. Loop context contains the scan buffer
// and a pointer to the task identity
//
// This is a bpf_loop callback, so offsets and addresses are validated for
// each iteration.
static long identity_scan_env_str(uint32_t idx, void* ctx) {
  struct identity_loop_ctx* loop_ctx = (struct identity_loop_ctx*)ctx;
  struct identity_scan_t* scan = loop_ctx->scan;
  if (scan == NULL) {
    return 1;
  }

  if (identity_scan_done(scan)) {
    return 1;
  }

  if (idx >= IDENTITY_MAX_PAGES * IDENTITY_MAX_STRINGS) {
    return 1;
  }

  unsigned long env_len = scan->env_end - scan->env_start;
  if (env_len > IDENTITY_MAX_ENV_SIZE) {
    env_len = IDENTITY_MAX_ENV_SIZE;
  }

  unsigned long str_addr;
  if (!identity_resolve_str_addr(scan, env_len, &str_addr)) {
    return 1;
  }

  long ret = bpf_probe_read_user_str(scan->buf, IDENTITY_BUF_SIZE, (const void*)str_addr);
  if (ret <= 0) {
    scan->off++;
    return 0;
  }

  uint32_t len = (uint32_t)ret;

  // bpf_probe_read_user_str returns buffer size (512) on truncation after
  // synthesising a NUL. The truncated chunk and its continuations are interior
  // to a single env value and must not be treated as new entries. Track
  // continuation until a non-truncated chunk (real NUL) is seen.
  bool truncated = (len == IDENTITY_BUF_SIZE);
  if (truncated) {
    scan->in_truncation = 1;
  } else if (scan->in_truncation) {
    // Tail of an overlong value; continuation ends here, do not match.
    scan->in_truncation = 0;
  } else {
    identity_try_match_env(loop_ctx->identity, scan, len);
    if (identity_scan_done(scan)) {
      return 1;
    }
  }

  if (identity_advance(scan, len, env_len)) {
    return 1;
  }
  return 0;
}

// Scan env for STACKROX_USER_* (max 16 KiB). Empty values are ignored.
__always_inline static bool identity_scan_env(identity_t* identity,
                                              struct metrics_by_hook_t* metrics) {
  struct task_struct* task = bpf_get_current_task_btf();
  unsigned long env_start = (unsigned long)task->mm->env_start;
  unsigned long env_end = (unsigned long)task->mm->env_end;
  if (env_start == 0 || env_end <= env_start) {
    metrics->ignored++;
    return false;
  }

  struct identity_scan_t* scan = get_identity_scan();
  if (scan == NULL) {
    metrics->error++;
    return false;
  }

  scan->env_start = env_start;
  scan->env_end = env_end;
  scan->found_username = false;
  scan->found_uid = false;
  scan->off = 0;
  scan->in_truncation = 0;

  struct identity_loop_ctx stack_ctx = {
      scan,
      identity,
  };

  bpf_loop(IDENTITY_MAX_PAGES * IDENTITY_MAX_STRINGS, identity_scan_env_str, &stack_ctx, 0);

  if (!identity_scan_done(scan)) {
    metrics->ignored++;
    return false;
  }

  return true;
}

__always_inline static void identity_fill(process_t* p) {
  __builtin_memset(&p->identity, 0, sizeof(p->identity));
  struct task_struct* task = bpf_get_current_task_btf();
  if (task == NULL) {
    return;
  }
  struct task_struct* leader = bpf_task_acquire(task->group_leader);
  if (leader == NULL) {
    return;
  }
  struct task_identity_value_t* storage = bpf_task_storage_get(&task_identity, leader, 0, 0);
  if (storage != NULL) {
    p->identity = storage->identity;
  }
  bpf_task_release(leader);
}

#endif
