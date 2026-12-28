//! 单飞（single-flight）护栏：同一类扫描不并发重复跑。
//!
//! 用一个 `AtomicBool` 做 try-acquire：抢到才执行，抢不到立即返回错误，
//! 不排队、不重复扫描。Guard 析构时释放，panic 穿越 spawn_blocking 闭包
//! 时也会随栈展开释放，不会把扫描永久锁死。

use std::sync::atomic::{AtomicBool, Ordering};

pub struct SingleFlight {
    running: AtomicBool,
    name: &'static str,
}

pub struct SingleFlightGuard<'a> {
    owner: &'a SingleFlight,
}

impl SingleFlight {
    pub const fn new(name: &'static str) -> Self {
        Self {
            running: AtomicBool::new(false),
            name,
        }
    }

    /// 尝试占用；已有同类扫描在跑时返回错误（不等待、不复用结果）。
    pub fn try_acquire(&self) -> Result<SingleFlightGuard<'_>, String> {
        self.running
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .map(|_| SingleFlightGuard { owner: self })
            .map_err(|_| format!("{}正在进行中，请勿重复触发", self.name))
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }
}

impl Drop for SingleFlightGuard<'_> {
    fn drop(&mut self) {
        self.owner.running.store(false, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_acquire_fails_until_guard_dropped() {
        static SCAN: SingleFlight = SingleFlight::new("测试扫描");
        let guard = SCAN.try_acquire().expect("first acquire");
        assert!(SCAN.is_running());
        let err = SCAN.try_acquire().err().expect("second acquire must fail");
        assert!(err.contains("正在进行中"), "unexpected error: {err}");
        drop(guard);
        assert!(!SCAN.is_running());
        // 释放后可再次占用
        let _guard2 = SCAN.try_acquire().expect("acquire after drop");
    }

    #[test]
    fn concurrent_acquire_only_one_wins() {
        static SCAN: SingleFlight = SingleFlight::new("并发扫描");
        let barrier = std::sync::Barrier::new(8);
        let wins = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    barrier.wait();
                    if let Ok(_guard) = SCAN.try_acquire() {
                        wins.fetch_add(1, Ordering::Relaxed);
                        // 持有一小会儿，确保其余线程都在占用期间尝试
                        std::thread::sleep(std::time::Duration::from_millis(50));
                    }
                });
            }
        });
        assert_eq!(wins.load(Ordering::Relaxed), 1);
        assert!(!SCAN.is_running());
    }
}
