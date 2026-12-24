#pragma once

// clang-format off
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
// clang-format on

// Returns the task's memory cgroup, or NULL if the controller is
// disabled or unreadable. Pointers are compared as scalars only,
// never passed to kfuncs. Shared by LSM hooks and exec/fork tracepoints
__always_inline static struct cgroup* task_memory_cgroup(struct task_struct* task) {
  if (!bpf_core_enum_value_exists(enum cgroup_subsys_id, memory_cgrp_id)) {
    return NULL;
  }
  return BPF_CORE_READ(task, cgroups, subsys[memory_cgrp_id], cgroup);
}
