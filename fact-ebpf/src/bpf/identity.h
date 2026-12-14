#pragma once

// clang-format off
#include "vmlinux.h"

#include "maps.h"
#include "types.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
// clang-format on

#ifdef FACT_USER_CORRELATION

// TODO(ROX-40378): make env vars configurable.
#  define IDENTITY_NAME_PREFIX "STACKROX_USER_NAME="
#  define IDENTITY_UID_PREFIX "STACKROX_USER_UID="
#  define IDENTITY_NAME_PREFIX_LEN (sizeof(IDENTITY_NAME_PREFIX) - 1)
#  define IDENTITY_UID_PREFIX_LEN (sizeof(IDENTITY_UID_PREFIX) - 1)
#  define IDENTITY_MAX_PREFIX_LEN \
    (IDENTITY_NAME_PREFIX_LEN > IDENTITY_UID_PREFIX_LEN ? IDENTITY_NAME_PREFIX_LEN : IDENTITY_UID_PREFIX_LEN)

#  define IDENTITY_PAGE_SIZE 4096
#  define IDENTITY_MAX_PAGES 4
#  define IDENTITY_MAX_STRINGS 256

struct identity_scan_t {
  unsigned long env_start;
  unsigned long env_end;
  unsigned long name_value;
  unsigned long uid_value;
  unsigned long page_base;
  __u32 scan_len;
  __u32 off;
  __u8 at_string_start;
};

struct identity_scratch_t {
  identity_t identity;
  struct identity_scan_t scan;
  char page[IDENTITY_PAGE_SIZE];
};

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, __u32);
  __type(value, struct identity_scratch_t);
  __uint(max_entries, 1);
} identity_scratch SEC(".maps");

__always_inline static struct identity_scratch_t* get_identity_scratch() {
  unsigned int zero = 0;
  return bpf_map_lookup_elem(&identity_scratch, &zero);
}

// Task-identity storage — centralized here to keep FACT_USER_CORRELATION guards in one place.
// The full identity is stored directly; no LRU indirection.
struct task_identity_value_t {
  identity_t identity;
  __u64 creator_cgroup;
};

struct {
  __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
  __type(key, __u32);
  __type(value, struct task_identity_value_t);
  __uint(max_entries, 0);
  __uint(map_flags, BPF_F_NO_PREALLOC);
} task_identity SEC(".maps");

__always_inline static struct metrics_by_hook_t* identity_metrics(void) {
  struct metrics_t* m = get_metrics();
  return m ? &m->identity : NULL;
}

__always_inline static struct metrics_by_hook_t* identity_fork_metrics(void) {
  struct metrics_t* m = get_metrics();
  return m ? &m->identity_fork : NULL;
}

extern int bpf_strnlen(const char* s, size_t n) __weak __ksym;

// Returns true if the task entered a new cgroup at exec.
//
// Prevents intra-cgroup execs from forging identity. Fails closed.
// Tracepoints are not inside the LSM preempt-disabled region, so we
// take an explicit RCU lock when the kfunc is available.
__always_inline static bool identity_runtime_entry(struct task_struct* task,
                                                   struct metrics_by_hook_t* metrics) {
  if (metrics) {
    metrics->total++;
  }
  unsigned long own_cgroup = (unsigned long)task_memory_cgroup(task);
  if (own_cgroup == 0) {
    if (metrics) {
      metrics->ignored++;
    }
    return false;
  }
  // Creator cgroup is recorded at fork and is immune to
  // reparenting (parent exit rewrites real_parent to the reaper in a
  // different cgroup without the child moving). Require it — a
  // differing current parent alone is not trusted for pre-existing
  // tasks.
  struct task_identity_value_t* creator_val = bpf_task_storage_get(&task_identity, task, 0, 0);
  if (creator_val != NULL && creator_val->creator_cgroup != 0) {
    bool is_entry = (unsigned long)creator_val->creator_cgroup != own_cgroup;
    if (!is_entry && metrics) {
      metrics->ignored++;
    }
    return is_entry;
  }
  if (metrics) {
    metrics->ignored++;
  }
  return false;
}

__always_inline static void identity_record_creator(struct task_struct* child, struct task_struct* parent,
                                                    struct metrics_by_hook_t* metrics) {
  unsigned long pcgroup = (unsigned long)task_memory_cgroup(parent);
  if (pcgroup == 0) {
    return;
  }
  struct task_identity_value_t* storage =
      bpf_task_storage_get(&task_identity, child, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
  if (storage == NULL) {
    if (metrics) {
      metrics->error++;
    }
    return;
  }
  storage->creator_cgroup = (__u64)pcgroup;
}

__always_inline static bool identity_copy_field(char* dst, __u32 dst_max, unsigned long src_addr) {
  if (src_addr == 0) {
    return false;
  }
  long ret = bpf_probe_read_user_str(dst, dst_max, (const void*)src_addr);
  if (ret > 0 && dst[0] != '\0') {
    return true;
  }
  dst[0] = '\0';
  return false;
}

__always_inline static bool identity_value_nonempty_at(unsigned long addr) {
  if (addr == 0) {
    return false;
  }
  char first = 0;
  return bpf_probe_read_user(&first, 1, (const void*)addr) == 0 && first != '\0';
}

// SWAR zero-byte check.
#  define IDENTITY_HAS_ZERO(word) (((word) - 0x0101010101010101ULL) & ~(word) & 0x8080808080808080ULL)

// Fallback when bpf_strnlen is unavailable. Takes scratch+off so verifier can prove off+len stays in page.
static __always_inline __u32 manual_strnlen(struct identity_scratch_t* scratch, __u32 off, __u32 max) {
  if (off >= IDENTITY_PAGE_SIZE) {
    return 0;
  }
  if (max > IDENTITY_PAGE_SIZE - off) {
    max = IDENTITY_PAGE_SIZE - off;
  }
  __u32 len = 0;
#  pragma unroll
  for (int i = 0; i < 512; i++) {
    if (len + 8 > max) {
      break;
    }
    __u32 idx = off + len;
    if (idx + 8 > IDENTITY_PAGE_SIZE) {
      break;
    }
    __u64 word;
    __builtin_memcpy(&word, &scratch->page[idx], 8);
    __u64 has_zero = IDENTITY_HAS_ZERO(word);
    if (has_zero) {
#  pragma unroll
      for (int b = 0; b < 8; b++) {
        if (scratch->page[idx + b] == '\0') {
          return len + b;
        }
      }
      return len;
    }
    len += 8;
  }
#  pragma unroll
  for (int i = 0; i < 8; i++) {
    if (len >= max) {
      break;
    }
    __u32 idx = off + len;
    if (idx >= IDENTITY_PAGE_SIZE) {
      break;
    }
    if (scratch->page[idx] == '\0') {
      return len;
    }
    len++;
  }
  return len;
}

// strnlen in the page buffer — bpf_strnlen if present.
static __always_inline __u32 identity_strnlen(struct identity_scratch_t* scratch, __u32 off, __u32 remaining) {
  if (off >= IDENTITY_PAGE_SIZE) {
    return 0;
  }
  if (remaining > IDENTITY_PAGE_SIZE - off) {
    remaining = IDENTITY_PAGE_SIZE - off;
  }
  const char* page_off = &scratch->page[off];
  __u32 len;
  if (bpf_ksym_exists(bpf_strnlen)) {
    int res = bpf_strnlen(page_off, remaining);
    if (res < 0) {
      len = 0;
    } else if ((__u32)res > remaining) {
      len = remaining;
    } else {
      len = (__u32)res;
    }
  } else {
    len = manual_strnlen(scratch, off, remaining);
    if (len > remaining) {
      len = remaining;
    }
  }
  return len;
}

// Prefix match at `off`; handles page-straddling via probe_read.
static __always_inline bool identity_try_match(struct identity_scratch_t* s, __u32 off, const char* prefix, __u32 prefix_len, unsigned long* out_value) {
  struct identity_scan_t* scan = &s->scan;
  if (prefix_len > IDENTITY_PAGE_SIZE || off > IDENTITY_PAGE_SIZE - prefix_len) {
    return false;
  }
  if (off + prefix_len <= scan->scan_len) {
    if (bpf_strncmp(&s->page[off], prefix_len, prefix) == 0) {
      unsigned long val_addr = scan->page_base + off + prefix_len;
      if (identity_value_nonempty_at(val_addr)) {
        *out_value = val_addr;
        return true;
      }
    }
  } else {
    unsigned long str_addr = scan->page_base + off;
    if (str_addr + prefix_len <= scan->env_end) {
      char tmp[IDENTITY_MAX_PREFIX_LEN];
      if (bpf_probe_read_user(tmp, prefix_len, (const void*)str_addr) == 0 && bpf_strncmp(tmp, prefix_len, prefix) == 0) {
        unsigned long val_addr = str_addr + prefix_len;
        if (identity_value_nonempty_at(val_addr)) {
          *out_value = val_addr;
          return true;
        }
      }
    }
  }
  return false;
}

// One string in the current page (bpf_loop callback).
static long identity_scan_string(__u32 idx, void* _ctx) {
  struct identity_scratch_t* s = get_identity_scratch();
  if (s == NULL) {
    return 1;
  }
  struct identity_scan_t* scan = &s->scan;

  if (scan->name_value && scan->uid_value) {
    return 1;
  }
  if (idx >= IDENTITY_MAX_STRINGS || scan->off >= scan->scan_len || scan->off >= IDENTITY_PAGE_SIZE) {
    return 1;
  }
  __u32 off = scan->off;
  __u32 scan_len = scan->scan_len;
  // clamp bounds for verifier
  CLAMP_MAX(scan_len, IDENTITY_PAGE_SIZE);
  if (off >= scan_len || off >= IDENTITY_PAGE_SIZE) {
    return 1;
  }
  __u32 remaining = scan_len - off;
  CLAMP_MAX(remaining, IDENTITY_PAGE_SIZE - off);

  if (scan->at_string_start) {
    if (!scan->name_value) {
      identity_try_match(s, off, IDENTITY_NAME_PREFIX, IDENTITY_NAME_PREFIX_LEN, &scan->name_value);
    }
    if (!scan->uid_value) {
      identity_try_match(s, off, IDENTITY_UID_PREFIX, IDENTITY_UID_PREFIX_LEN, &scan->uid_value);
    }
    if (scan->name_value && scan->uid_value) {
      return 1;
    }
  }

  __u32 len = identity_strnlen(s, off, remaining);
  if (len == remaining) {
    // Straddles next page; continuation skips prefix match.
    scan->at_string_start = 0;
    scan->off = scan->scan_len;
    return 1;
  }
  scan->at_string_start = 1;
  scan->off = off + len + 1;
  if (scan->off >= scan->scan_len) {
    return 1;
  }
  if (scan->name_value && scan->uid_value) {
    return 1;
  }
  return 0;
}

// One page of the environment (bpf_loop callback).
static long identity_scan_page(__u32 idx, void* _ctx) {
  struct identity_scratch_t* s = get_identity_scratch();
  if (s == NULL) {
    return 1;
  }
  struct identity_scan_t* scan = &s->scan;

  if (scan->name_value != 0 && scan->uid_value != 0) {
    return 1;
  }
  if (idx >= IDENTITY_MAX_PAGES) {
    return 1;
  }
  unsigned long page_base = scan->env_start + (unsigned long)idx * IDENTITY_PAGE_SIZE;
  if (page_base >= scan->env_end) {
    return 1;
  }
  unsigned long remaining = scan->env_end - page_base;
  __u32 scan_len = remaining > IDENTITY_PAGE_SIZE ? IDENTITY_PAGE_SIZE : (__u32)remaining;
  scan->page_base = page_base;
  scan->scan_len = scan_len;
  scan->off = 0;

  if (bpf_probe_read_user(s->page, scan_len, (const void*)page_base) < 0) {
    return 1;
  }

  bpf_loop(IDENTITY_MAX_STRINGS, identity_scan_string, NULL, 0);
  // If the callback budget expired before finishing the page, the
  // next page's string-boundary state is invalid (we skipped the
  // remainder of this page). Stop scanning rather than risk a false
  // positive inside a value on the next page.
  if (scan->off < scan->scan_len && !(scan->name_value && scan->uid_value)) {
    return 1;
  }
  return 0;
}

// Scan env for STACKROX_USER_* (max 16 KiB). Empty values are ignored.
__always_inline static bool identity_scan_env(struct identity_scratch_t* s,
                                              struct metrics_by_hook_t* metrics) {
  struct task_struct* task = bpf_get_current_task_btf();
  unsigned long env_start = BPF_CORE_READ(task, mm, env_start);
  unsigned long env_end = BPF_CORE_READ(task, mm, env_end);
  if (env_start == 0 || env_end <= env_start) {
    if (metrics) {
      metrics->ignored++;
    }
    return false;
  }

  s->scan.env_start = env_start;
  s->scan.env_end = env_end;
  s->scan.name_value = 0;
  s->scan.uid_value = 0;
  s->scan.page_base = 0;
  s->scan.scan_len = 0;
  s->scan.off = 0;
  s->scan.at_string_start = 1;

  bpf_loop(IDENTITY_MAX_PAGES, identity_scan_page, NULL, 0);

  // Defensive: early match already rejects empty values, but re-check
  // in case the scanner raced or a future change bypasses the guard.
  if (!identity_value_nonempty_at(s->scan.name_value)) {
    s->scan.name_value = 0;
  }
  if (!identity_value_nonempty_at(s->scan.uid_value)) {
    s->scan.uid_value = 0;
  }

  if (s->scan.name_value == 0 && s->scan.uid_value == 0) {
    if (metrics) {
      metrics->ignored++;
    }
    return false;
  }

  __builtin_memset(&s->identity, 0, sizeof(s->identity));
  if (!((int)identity_copy_field(s->identity.username, IDENTITY_USERNAME_MAX, s->scan.name_value) |
        (int)identity_copy_field(s->identity.uid, IDENTITY_UID_MAX, s->scan.uid_value))) {
    if (metrics) {
      metrics->ignored++;
    }
    return false;
  }
  return true;
}

__always_inline static bool identity_is_empty(const identity_t* id) {
  return id->username[0] == '\0' && id->uid[0] == '\0';
}

__always_inline static bool identity_copy_to_task_storage(struct task_struct* task, const identity_t* identity) {
  struct task_identity_value_t* storage =
      bpf_task_storage_get(&task_identity, task, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
  if (storage == NULL) {
    return false;
  }
  __builtin_memcpy(&storage->identity, identity, sizeof(*identity));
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
  if (storage != NULL && !identity_is_empty(&storage->identity)) {
    p->identity = storage->identity;
  }
  bpf_task_release(leader);
}

#endif
