use aya::maps::{MapData, PerCpuArray};
use prometheus_client::registry::Registry;

use fact_ebpf::{KernelMetric, metrics_t};

use crate::metrics::MetricEvents;

use super::EventCounter;

macro_rules! define_kernel_metrics {
    ($($(#[$meta:meta])? $hook:ident),+ $(,)?) => {
        pub struct KernelMetrics {
            $(
                $(#[$meta])?
                $hook: EventCounter,
            )+
            map: PerCpuArray<MapData, metrics_t>,
        }

        impl KernelMetrics {
            pub fn new(kernel_metrics: PerCpuArray<MapData, metrics_t>) -> Self {
                $(
                    $(#[$meta])?
                    let $hook = EventCounter::new(
                        concat!("kernel_", stringify!($hook), "_events"),
                        concat!("Events processed by the ", stringify!($hook), " LSM hook"),
                        &[],
                    );
                )+

                KernelMetrics {
                    $(
                        $(#[$meta])?
                        $hook,
                    )+
                    map: kernel_metrics,
                }
            }

            pub fn register(&self, reg: &mut Registry) {
                $(
                    $(#[$meta])?
                    self.$hook.register(reg);
                )+
            }

            pub fn collect(&self) -> anyhow::Result<()> {
                let metrics = self
                    .map
                    .get(&0, 0)?
                    .iter()
                    .fold(metrics_t::default(), |acc, x| acc.accumulate(x));

                $(
                    $(#[$meta])?
                    Self::refresh_labels(&self.$hook, &metrics.$hook);
                )+

                Ok(())
            }

            fn refresh_labels(ec: &EventCounter, m: &impl KernelMetric) {
                ec.counter.clear();
                for (label, value) in m.encode() {
                    ec.counter
                        .get_or_create(&MetricEvents{ label: label.into() })
                        .inc_by(value);
                }
            }
        }
    };
}

define_kernel_metrics!(
    file_open,
    path_link,
    path_unlink,
    path_chmod,
    path_chown,
    path_rename,
    path_mkdir,
    path_rmdir,
    d_instantiate,
    inode_setxattr,
    inode_removexattr,
    inode_set_acl,
    sb_mount,
    sb_umount,
    move_mount,
    path_symlink,
    #[cfg(feature = "user-correlation")]
    identity,
    #[cfg(feature = "user-correlation")]
    identity_fork,
);
