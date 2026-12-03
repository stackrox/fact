#pragma once

// clang-format off
#include "types.h"

#include "vmlinux.h"

#include <bpf/bpf_helpers.h>

/**
 * Helper struct with buffers for various operations
 */
struct helper_t {
  char buf[PATH_MAX * 2];
  const unsigned char* array[16];
};

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, __u32);
  __type(value, struct helper_t);
  __uint(max_entries, 1);
} helper_map SEC(".maps");

__always_inline static struct helper_t* get_helper() {
  unsigned int zero = 0;
  return bpf_map_lookup_elem(&helper_map, &zero);
}

struct {
  __uint(type, BPF_MAP_TYPE_LPM_TRIE);
  __type(key, struct path_prefix_t);
  __type(value, char);
  __uint(max_entries, 256);
  __uint(map_flags, BPF_F_NO_PREALLOC);
} path_prefix SEC(".maps");

/**
 * Helper struct holding a path in a buffer and its current length.
 *
 * The memory layout of this type is compliant with the requirements for
 * BPF_MAP_TYPE_LPM_TRIE lookups.
 *
 * We don't need access from userspace to this type, so we don't need
 * to define it in types.h.
 *
 * On some hooks the path might need to be handcrafted from multiple
 * sources, like a struct path* and a struct dentry*. In those cases the
 * verifier will think we can copy PATH_MAX bytes for each operation, so
 * the buffer here is (PATH_MAX * 2) in size to keep the verifier happy.
 */
struct bound_path_t {
  unsigned int len;
  char path[PATH_MAX * 2];
};

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, __u32);
  __type(value, struct bound_path_t);
  __uint(max_entries, 2);
} bound_path_heap SEC(".maps");

typedef enum {
  BOUND_PATH_MAIN = 0,
  BOUND_PATH_ALTERNATE = 1,
} bound_path_buffer_t;

__always_inline static struct bound_path_t* get_bound_path(bound_path_buffer_t key) {
  return bpf_map_lookup_elem(&bound_path_heap, &key);
}

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 8 * 1024 * 1024);
} rb SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, inode_key_t);
  __type(value, inode_value_t);
  __uint(max_entries, 65536);
  __uint(map_flags, BPF_F_NO_PREALLOC);
} inode_map SEC(".maps");

// Context for correlating operations in d_instantiate
struct d_instantiate_ctx_t {
  struct bound_path_t path;
  inode_key_t parent_inode;
  monitored_t monitored;
  file_activity_type_t event_type;
  char symlink_target[PATH_MAX];
};

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, __u64);
  __type(value, struct d_instantiate_ctx_t);
  __uint(max_entries, 512);
} d_instantiate_ctx SEC(".maps");

__always_inline static struct d_instantiate_ctx_t* get_d_instantiate_ctx() {
  __u64 pid = bpf_get_current_pid_tgid();
  return bpf_map_lookup_elem(&d_instantiate_ctx, &pid);
}

__always_inline static long delete_d_instantiate_ctx() {
  __u64 pid = bpf_get_current_pid_tgid();
  return bpf_map_delete_elem(&d_instantiate_ctx, &pid);
}

__always_inline static struct d_instantiate_ctx_t* get_or_insert_d_instantiate_ctx() {
  static const struct d_instantiate_ctx_t empty_ctx = {
    .event_type = FILE_ACTIVITY_INIT,
  };

  __u64 pid = bpf_get_current_pid_tgid();
  struct d_instantiate_ctx_t* ctx = bpf_map_lookup_elem(&d_instantiate_ctx, &pid);
  if (ctx != NULL) {
    // Clear the event type so `d_instantiate` doesn't trigger by accident
    ctx->event_type = FILE_ACTIVITY_INIT;
    return ctx;
  }

  if (bpf_map_update_elem(&d_instantiate_ctx, &pid, &empty_ctx, BPF_NOEXIST) != 0) {
    return NULL;
  }

  ctx = bpf_map_lookup_elem(&d_instantiate_ctx, &pid);
  if (ctx == NULL) {
    return NULL;
  }
  return ctx;
}

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, __u32);
  __type(value, struct metrics_t);
  __uint(max_entries, 1);
} metrics SEC(".maps");

// Track pid_tgid of overlayfs file_open events so we can skip the
// duplicate underlying filesystem event that follows immediately.
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, __u64);
  __type(value, char);
  __uint(max_entries, 256);
} overlayfs_dedup SEC(".maps");

__always_inline static struct metrics_t* get_metrics() {
  unsigned int zero = 0;
  return bpf_map_lookup_elem(&metrics, &zero);
}

// Identity scan parameters: the environment block is read in windows of
// IDENTITY_SCAN_WINDOW bytes, carrying the last IDENTITY_SCAN_CARRY
// bytes of each window into the next so a variable prefix (up to
// IDENTITY_PREFIX_MAX bytes, see identity.h) cannot straddle a boundary
// unnoticed. The total scan is capped at 16 KiB.
#define IDENTITY_SCAN_WINDOW 1024
#define IDENTITY_SCAN_CARRY 18
#define IDENTITY_SCAN_MAX_WINDOWS 16

// Identity seed attached to a task, stored on the thread-group leader so
// every thread of a process shares one seed. 0 means unseeded.
struct {
  __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
  __type(key, __u32);
  __type(value, __u64);
  __uint(max_entries, 0);
  __uint(map_flags, BPF_F_NO_PREALLOC);
} task_identity SEC(".maps");

// Identity records are deduplicated by using the identity itself as the map
// key: the kernel's jhash plus full memcmp gives exact-match lookups
// with no BPF-side hashing. On a miss a monotonic seed is minted.
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, identity_t);
  __type(value, __u64);
  __uint(max_entries, 256);
} identity_to_seed SEC(".maps");

// Reverse direction, for userspace resolution of seeds into identities.
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, __u64);
  __type(value, identity_t);
  __uint(max_entries, 256);
} seed_to_identity SEC(".maps");

// Monotonic seed counter; the minted seed is the fetch-and-add result
// plus one because 0 is reserved for "unseeded".
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __type(key, __u32);
  __type(value, __u64);
  __uint(max_entries, 1);
} identity_counter SEC(".maps");

// Scan state threaded through the bpf_loop callbacks in identity.h:
// callbacks are verified once and run thousands of times, so state that
// persists across bytes (and windows) must live here rather than on the
// stack. The value fields are user addresses of each variable's value;
// 0 means "not found".
struct identity_scan_t {
  unsigned long total;      // Combined carry+chunk length of the window.
  unsigned long user_base;  // User address of the chunk's first byte.
  unsigned long name_value; // User address of the STACKROX_USER_NAME value.
  unsigned long uid_value;  // User address of the STACKROX_USER_UID value.
  bool start_of_string;     // Next byte follows a NUL boundary.
};

// Round a byte count up to a multiple of 8 so whole u64 words can be
// loaded from the window buffer; bytes past the carry+chunk data are
// stale padding, skipped by the scan's per-byte bound checks.
#define IDENTITY_SCAN_ROUND8(x) ((((x) + 7) / 8) * 8)

// Longest variable prefix we match ("STACKROX_USER_NAME="). A window
// boundary can never hide a prefix start because the last
// IDENTITY_PREFIX_MAX - 1 bytes of each window are carried over into
// the next. Defined here because the scratch struct pads its window by
// the same amount: clang hoists &s->window[base] into a stack spill in
// the byte loop's preheader whose range predates the room checks, and
// the verifier cannot relate the reloaded pointer to them — the pad
// makes the worst-case 19-byte memcmp at the last window byte stay
// inside the map value regardless of register allocation.
#define IDENTITY_PREFIX_MAX 19

// Per-CPU scratch for building the identity record and scanning the
// environment; the 512-byte BPF stack forbids these buffers on the
// stack. The window buffer carries IDENTITY_SCAN_CARRY bytes of the
// previous window in front of the current one, padded to whole words.
struct identity_scratch_t {
  identity_t identity;
  struct identity_scan_t scan;
  char window[IDENTITY_SCAN_ROUND8(IDENTITY_SCAN_WINDOW + IDENTITY_SCAN_CARRY)];
  // memcmp safety pad, never read at runtime: the scan's room check
  // returns before a memcmp whose prefix would cross total. See
  // IDENTITY_PREFIX_MAX above.
  char memcmp_pad[IDENTITY_PREFIX_MAX - 1];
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

uint64_t host_mount_ns;

// clang-format on
