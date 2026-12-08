#pragma once

// clang-format off
#include "vmlinux.h"

#include "maps.h"
#include "types.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
// clang-format on

// Longest variable prefix we match ("STACKROX_USER_NAME="). A window
// boundary can never hide a prefix start because the last
// IDENTITY_PREFIX_MAX - 1 bytes of each window are carried over into
// the next. The define lives in maps.h, alongside the memcmp safety
// pad it sizes.

#define IDENTITY_NAME_PREFIX "STACKROX_USER_NAME="
#define IDENTITY_UID_PREFIX "STACKROX_USER_UID="

// Blob zeroing as a bpf_loop callback. A plain loop will not do: the
// induction variable indexes the identity record, which keeps it precise in the
// verifier's state, so iterations never compare equal, the loop cannot
// be pruned, and the verifier simulates every iteration — a large slice
// of its jump-sequence budget. A bpf_loop callback is verified once.
//
// bpf_loop's callback ctx argument only accepts a stack pointer or
// NULL (ARG_PTR_TO_STACK_OR_NULL), so the callback receives no data
// through ctx and looks up the per-CPU scratch itself; bpf_loop runs
// synchronously and BPF programs do not migrate, so the lookup yields
// the same CPU's scratch the caller prepared. The bound on i is
// re-derived here because the verifier checks the callback standalone,
// with no knowledge of the caller's nr_loops argument.
//
// __builtin_memset of this size compiles to a libc call (which BPF has
// no runtime for) and clang's loop-idiom recognition turns a plain
// clearing loop back into memset, hence the volatile byte store. The
// identity record must be fully zeroed before it is filled or stale
// bytes from a previous exec on the same CPU corrupt the exact-match
// key; the scan only zeroes lazily, once a variable has been found.
static int identity_zero_byte(__u32 i, void* ctx) {
  struct identity_scratch_t* s = get_identity_scratch();
  if (s == NULL) {
    return 1;
  }
  unsigned long idx = i;
  if (idx >= sizeof(s->identity)) {
    return 1;
  }
  volatile char* identity = (volatile char*)&s->identity;
  identity[idx] = 0;
  return 0;
}

// SWAR ("SIMD within a register") NUL detection over a u64 word: one
// load and three ALU ops classify eight bytes, because a byte b is
// zero iff (b - 0x01) borrows into its high bit AND b's own high bit
// was clear — the ~word term cancels the false positives from bytes
// 0x80-0xFF, which already have the high bit set.
#define IDENTITY_HAS_ZERO(word) (((word) - 0x0101010101010101UL) & ~(word) & 0x8080808080808080UL)

// Per-word state machine for one scan window, as a bpf_loop callback
// for the same verifier-budget and ctx reasons as identity_zero_byte.
// The fast path skips whole words that are mid-string with no NUL
// byte; the slow path walks bytes individually only at string starts
// and NUL boundaries, reading s->window[base + b] directly (not the
// loaded word) so the byte order stays whatever the architecture
// gives us. Pure detection: only the value addresses are recorded, and
// the loop stops as soon as both variables are found.
static int identity_scan_word(__u32 i, void* ctx) {
  struct identity_scratch_t* s = get_identity_scratch();
  if (s == NULL) {
    return 1;
  }
  struct identity_scan_t* sc = &s->scan;

  if (sc->name_value != 0 && sc->uid_value != 0) {
    return 1;  // Both found: stop scanning.
  }

  // Bounds are re-derived here because the verifier checks the callback
  // standalone, with no knowledge of the caller's nr_loops argument; all
  // the index arithmetic runs in 64 bits end to end (see
  // identity_zero_byte for the sub-register width trap).
  unsigned long total = sc->total;
  if (total > IDENTITY_SCAN_CARRY + IDENTITY_SCAN_WINDOW) {
    return 1;
  }
  unsigned long base = (unsigned long)i * 8;
  if (base + 8 > sizeof(s->window)) {
    return 1;
  }

  // Fast path: mid-string with no NUL in this word — nothing to do.
  // The memcpy has a constant size so clang expands it inline; a
  // variable-size memcpy would be a libc call, which BPF has no runtime
  // for. Unaligned 8-byte loads are fine on x86-64 and arm64.
  __u64 word;
  __builtin_memcpy(&word, &s->window[base], 8);
  if (!sc->start_of_string && IDENTITY_HAS_ZERO(word) == 0) {
    return 0;
  }

  // Slow path: the word sits at a string start, contains a NUL, or
  // overlaps stale padding past total; walk its bytes individually.
  for (int b = 0; b < 8; b++) {
    unsigned long idx = base + (unsigned long)b;
    if (idx >= total) {
      return 0;  // Stale padding beyond this window's data.
    }
    if (idx + IDENTITY_PREFIX_MAX > total) {
      // A prefix starting at idx cannot complete inside this window's
      // valid data — return rather than skip, so the memcmp is never
      // reached with a ragged window. (Semantics only: the verifier
      // bounds the memcmp by the scratch value, via the memcmp_pad —
      // clang hoists &s->window[base] into a preheader spill whose
      // range predates this check, so the check cannot bound the
      // memcmp pointer itself. The last IDENTITY_PREFIX_MAX - 1 bytes
      // of a full window are exactly the next window's carry and are
      // re-examined there; in the final partial window they sit past
      // the end of the environment where no prefix could complete.)
      return 0;
    }
    char c = s->window[idx];
    if (sc->start_of_string && c != '\0') {
      // Map the combined-buffer offset back to the user address: the
      // carry region covers [user_base - IDENTITY_SCAN_CARRY, user_base).
      unsigned long value_base = sc->user_base - IDENTITY_SCAN_CARRY + idx;
      if (sc->name_value == 0 && __builtin_memcmp(&s->window[idx], IDENTITY_NAME_PREFIX,
                                                  sizeof(IDENTITY_NAME_PREFIX) - 1) == 0) {
        sc->name_value = value_base + sizeof(IDENTITY_NAME_PREFIX) - 1;
      } else if (sc->uid_value == 0 && __builtin_memcmp(&s->window[idx], IDENTITY_UID_PREFIX,
                                                        sizeof(IDENTITY_UID_PREFIX) - 1) == 0) {
        sc->uid_value = value_base + sizeof(IDENTITY_UID_PREFIX) - 1;
      }
      if (sc->name_value != 0 && sc->uid_value != 0) {
        return 1;  // Both found: stop scanning.
      }
    }
    sc->start_of_string = (c == '\0');
  }
  return 0;
}

// The memory cgroup of a task, as a comparable scalar. Only ever
// compared, never passed to kfuncs, so the probe-read scalar is fine
// (see identity_seed_of for the case where it is not).
__always_inline static unsigned long identity_memory_cgroup(struct task_struct* task) {
  if (!bpf_core_enum_value_exists(enum cgroup_subsys_id, memory_cgrp_id)) {
    return 0;
  }
  return (unsigned long)BPF_CORE_READ(task, cgroups, subsys[memory_cgrp_id], cgroup);
}

// Whether this exec may introduce or change the tree colour. Only
// runtime-entry tasks — those whose parent lives in a different memory
// cgroup, i.e. container roots, exec sessions, and probes — are
// scraped. Intra-container execs keep their marker untouched, which
// makes the colour tamper-proof from inside the tree: a process cannot
// fabricate or strip its way to a different colour, and children never
// pay for a scan at all (the fork hook carries the marker).
//
// Runtime-entry tasks are rescraped on every exec, even when already
// marked, because the argv-prepend carrier delivers a session's
// identity only at the wrapper's second exec (env(1) copying its
// arguments into the environment). Residual seam: that second exec is
// performed by container-controlled code, so a session's first process
// can equally re-exec with fabricated variables and recolour itself; a
// runtime-level environment injection would close it.
__always_inline static bool identity_runtime_entry() {
  struct task_struct* task = bpf_get_current_task_btf();
  unsigned long own = identity_memory_cgroup(task);
  if (own == 0) {
    // No memory cgroup readable: fail closed, no scraping.
    return false;
  }
  // real_parent is __rcu; the acquire accepts the rcu pointer (KF_RCU)
  // and pins the parent's lifetime for the read.
  struct task_struct* parent = bpf_task_acquire(task->real_parent);
  if (parent == NULL) {
    return false;
  }
  unsigned long parent_cgroup = identity_memory_cgroup(parent);
  bpf_task_release(parent);
  return parent_cgroup != own;
}

// Scan the environment of the current task for the STACKROX_USER_*
// identity variables, filling the identity record in the scratch.
// Returns true when at least one of them was found.
//
// The environment is a contiguous block of NUL-separated "NAME=value"
// strings between mm->env_start and mm->env_end; those bounds are only
// finalised once the exec has completed, which is exactly when
// sched_process_exec fires. The block is read in windows with the tail
// of each window carried into the next so a prefix cannot straddle a
// boundary unnoticed. The scan is two-phase for cost: word-stepping
// detection (SWAR NUL detection per u64, memcmp only at string starts)
// records value addresses only and stops early once both variables are
// found, and the identity record is zeroed and filled afterwards — so
// an exec that carries no variables never pays for either.
__always_inline static bool identity_scan_env(struct identity_scratch_t* s) {
  if (!identity_runtime_entry()) {
    return false;
  }
  struct task_struct* task = bpf_get_current_task_btf();
  unsigned long env_start = BPF_CORE_READ(task, mm, env_start);
  unsigned long env_end = BPF_CORE_READ(task, mm, env_end);
  if (env_start == 0 || env_end <= env_start) {
    return false;
  }

  s->scan.start_of_string = true;
  s->scan.name_value = 0;
  s->scan.uid_value = 0;

  for (int w = 0; w < IDENTITY_SCAN_MAX_WINDOWS; w++) {
    unsigned long addr = env_start + (unsigned long)w * IDENTITY_SCAN_WINDOW;
    if (addr >= env_end) {
      break;
    }
    unsigned long remaining = env_end - addr;
    if (remaining > IDENTITY_SCAN_WINDOW) {
      remaining = IDENTITY_SCAN_WINDOW;
    }
    unsigned int chunk = (unsigned int)remaining;

    // User data lands after the carry region at the front of the window.
    if (bpf_probe_read_user(&s->window[IDENTITY_SCAN_CARRY], chunk, (const void*)addr) != 0) {
      break;
    }

    s->scan.total = IDENTITY_SCAN_CARRY + chunk;
    s->scan.user_base = addr;
    // The callback takes no ctx (bpf_loop only accepts a stack pointer
    // or NULL there) and looks up the per-CPU scratch itself. One
    // invocation per u64 word; words past this window's data no-op
    // through the callback's bound checks.
    bpf_loop(sizeof(s->window) / 8, identity_scan_word, NULL, 0);

    if (s->scan.name_value != 0 && s->scan.uid_value != 0) {
      break;  // Both found: stop reading windows.
    }
    if (chunk < IDENTITY_SCAN_WINDOW) {
      break;  // Last (partial) window; nothing more to carry.
    }

    // Carry the tail into the front for the next window. Byte-wise copy:
    // the regions overlap inside the same buffer.
    for (unsigned int i = 0; i < IDENTITY_SCAN_CARRY; i++) {
      s->window[i] = s->window[IDENTITY_SCAN_WINDOW + i];
    }
  }

  if (s->scan.name_value == 0 && s->scan.uid_value == 0) {
    // No identity in this environment: keep any marker the task already
    // carries (task storage survives exec, so wrappers that strip the
    // variables do not decolour the tree).
    return false;
  }

  // Fill phase: zero lazily, then read the found values straight from
  // user memory, so they may span window boundaries.
  bpf_loop(sizeof(s->identity), identity_zero_byte, NULL, 0);
  if (s->scan.name_value != 0) {
    bpf_probe_read_user_str(s->identity.username, IDENTITY_USERNAME_MAX,
                            (const void*)s->scan.name_value);
  }
  if (s->scan.uid_value != 0) {
    bpf_probe_read_user_str(s->identity.uid, IDENTITY_UID_MAX, (const void*)s->scan.uid_value);
  }
  return true;
}

// Look up (or mint) the seed for the identity in the scratch. Returns 0 on
// failure. Seeds are minted from a monotonic counter via an atomic
// fetch-and-add; 0 is reserved for "unseeded", hence the +1.
__always_inline static __u64 identity_mint_or_lookup(struct identity_scratch_t* s) {
  __u64* seed = bpf_map_lookup_elem(&identity_to_seed, &s->identity);
  if (seed != NULL) {
    return *seed;
  }

  __u32 zero = 0;
  __u64* counter = bpf_map_lookup_elem(&identity_counter, &zero);
  if (counter == NULL) {
    return 0;
  }
  __u64 minted = __sync_fetch_and_add(counter, 1) + 1;

  // Best effort: a losing racer inserts the canonical identity_to_seed
  // entry first and the BPF_NOEXIST inserts here fail; both directions
  // stay LRU-bounded and userspace resolves either seed to the identity.
  bpf_map_update_elem(&identity_to_seed, &s->identity, &minted, BPF_NOEXIST);
  bpf_map_update_elem(&seed_to_identity, &minted, &s->identity, BPF_NOEXIST);
  return minted;
}

// Seed of a task's thread group: task storage lives on the group leader
// so all threads of a process share one colour. group_leader must be
// read with a direct dereference: BPF_CORE_READ probe-reads it into
// stack memory, which the verifier tracks as an integer scalar, and
// kfunc type safety rejects scalars where a typed task_struct pointer is
// required. The direct load yields an untrusted pointer, which
// bpf_task_acquire (registered KF_ACQUIRE | KF_RCU, without
// KF_TRUSTED_ARGS) accepts; the acquire also pins the leader's lifetime.
__always_inline static __u64 identity_seed_of(struct task_struct* task) {
  struct task_struct* leader = bpf_task_acquire(task->group_leader);
  if (leader == NULL) {
    return 0;
  }
  __u64 seed = 0;
  __u64* storage = bpf_task_storage_get(&task_identity, leader, 0, 0);
  if (storage != NULL) {
    seed = *storage;
  }
  bpf_task_release(leader);
  return seed;
}

// Store the seed on a task's own storage. Callers pass the task-group
// leader: at sched_process_exec current is already the leader (de_thread
// ran in begin_new_exec), and at sched_process_fork the child of a new
// process is its own leader.
__always_inline static void identity_set_seed(struct task_struct* task, __u64 seed) {
  __u64* storage = bpf_task_storage_get(&task_identity, task, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
  if (storage == NULL) {
    return;
  }
  *storage = seed;
}
