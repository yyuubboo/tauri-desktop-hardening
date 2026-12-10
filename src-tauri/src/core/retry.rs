//! 请求重试底座：指数退避 + 抖动 + 重试预算。
//!
//! # 为什么不是"失败就再来一次"
//!
//! 服务端扛不住通常不是因为请求总量大，而是因为失败之后短时间内**成倍**涌回来的请求。
//! 一次超时会触发一次重试，重试再超时又触发两次，两秒内一个客户端的流量能放大几十倍，
//! 这叫**重试放大**；若成千上万个客户端同时开始重试，退避曲线还完全对齐，
//! 就会在服务端恢复的瞬间形成**惊群效应**，把它再次打挂。
//!
//! 所以这个模块做三件事：
//!
//! 1. **指数退避**：第 n 次重试等 `base * 2^(n-1)`，给服务端恢复时间，并让总等待时间有上限。
//! 2. **抖动**：把等待时间随机化，让不同客户端的重试时刻**去同步**，
//!    避免同时落在同一个时间点上。
//! 3. **预算**：给每个客户端一个令牌桶。桶空了就直接放弃，宁可让一个请求失败，
//!    也不让它在集体故障时继续加码——这是"保护服务端"和"别把自己拖死"的同一件事。
//!
//! # 确定性
//!
//! 延迟计算不读系统时钟、随机数由种子驱动、睡眠交给 `Sleeper` 抽象。
//! 于是整套退避逻辑可以在单元测试里跑得飞快又完全可复现。
//! 这是刻意的：退避算法一旦不可测，就没人敢改它。

use std::time::Duration;

/// 抖动策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Jitter {
    /// 不抖动。只适合单机、确定性场景，生产环境会放大惊群。
    None,
    /// 在 `[0, 指数值]` 内均匀取值。AWS 推荐的默认选择，去同步效果最好。
    Full,
    /// 在上一次实际延迟的三倍内取值，且不低于基础值。
    /// 高峰期比 Full 更平滑，代价是尾部等待更长。
    Decorrelated,
}

#[derive(Debug, Clone, Copy)]
pub struct BudgetConfig {
    /// 令牌桶容量，也就是连续失败时最多允许多少次重试
    pub capacity: f64,
    /// 每次成功请求补回的令牌数，让桶能慢慢充满
    pub refund_per_success: f64,
}

impl Default for BudgetConfig {
    fn default() -> Self {
        Self {
            capacity: 10.0,
            refund_per_success: 1.0,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct RetryPolicy {
    /// 总尝试次数（含首次），1 表示不重试
    pub max_attempts: u32,
    /// 首次重试的基础等待
    pub base: Duration,
    /// 单次等待的硬上限，防止指数爆炸
    pub cap: Duration,
    pub jitter: Jitter,
    pub budget: BudgetConfig,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 4,
            base: Duration::from_millis(200),
            cap: Duration::from_secs(5),
            jitter: Jitter::Full,
            budget: BudgetConfig::default(),
        }
    }
}

/// 令牌桶。只做记账，不读时钟：补令牌的时机由调用方（成功回调）决定。
pub struct RetryBudget {
    tokens: f64,
    config: BudgetConfig,
}

impl RetryBudget {
    pub fn new(config: BudgetConfig) -> Self {
        Self {
            tokens: config.capacity,
            config,
        }
    }

    pub fn tokens(&self) -> f64 {
        self.tokens
    }

    fn try_spend(&mut self) -> bool {
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    fn refund(&mut self) {
        self.tokens = (self.tokens + self.config.refund_per_success).min(self.config.capacity);
    }
}

/// 错误分类。由调用方告诉底座"这个错值不值得再试"。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryClass {
    Retry,
    /// 服务端给了明确的 Retry-After，尊重它（取两者较大值）
    RetryAfter(Duration),
    /// 认证失败、参数非法之类，重试只会浪费
    Fatal,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RetryFailure<E> {
    Fatal(E),
    Exhausted { last: E, attempts: u32 },
    BudgetExhausted { last: E, attempts: u32 },
}

/// 睡眠抽象。测试里换成记录器，生产里换成真线程。
pub trait Sleeper {
    fn sleep(&mut self, duration: Duration);
}

pub struct ThreadSleeper;

impl Sleeper for ThreadSleeper {
    fn sleep(&mut self, duration: Duration) {
        if !duration.is_zero() {
            std::thread::sleep(duration);
        }
    }
}

pub struct NoopSleeper;

impl Sleeper for NoopSleeper {
    fn sleep(&mut self, _duration: Duration) {}
}

/// 记录每次实际等待，用来断言退避曲线。
#[derive(Default)]
pub struct RecordingSleeper {
    pub slept: Vec<Duration>,
}

impl Sleeper for RecordingSleeper {
    fn sleep(&mut self, duration: Duration) {
        self.slept.push(duration);
    }
}

/// SplitMix64。不引入 rand 依赖，同一个种子必然得到同一条曲线。
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// [0, 1) 之间的浮点
    fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / ((1u64 << 53) as f64)
    }
}

pub struct RequestRetrier {
    policy: RetryPolicy,
    budget: RetryBudget,
    rng: SplitMix64,
    prev_delay: Duration,
}

impl RequestRetrier {
    pub fn new(policy: RetryPolicy) -> Self {
        Self::with_seed(policy, 0x5DEE_CE66_D000_0000)
    }

    pub fn with_seed(policy: RetryPolicy, seed: u64) -> Self {
        Self {
            budget: RetryBudget::new(policy.budget),
            policy,
            rng: SplitMix64(seed),
            prev_delay: policy.base,
        }
    }

    pub fn budget_tokens(&self) -> f64 {
        self.budget.tokens()
    }

    /// 第 `retry_index` 次重试该等多久（retry_index 从 1 开始）。
    /// 计算过程会更新内部随机状态与上一次延迟，所以同一个 retrier 连续调用是"推进"而不是"查询"。
    pub fn planned_delay(&mut self, retry_index: u32) -> Duration {
        let base_ms = self.policy.base.as_millis() as u64;
        let cap_ms = self.policy.cap.as_millis() as u64;

        let factor = 1u64
            .checked_shl(retry_index.saturating_sub(1))
            .unwrap_or(u64::MAX);
        let exp_ms = base_ms.saturating_mul(factor).min(cap_ms);

        let delay_ms = match self.policy.jitter {
            Jitter::None => exp_ms,
            Jitter::Full => (self.rng.next_f64() * exp_ms as f64) as u64,
            Jitter::Decorrelated => {
                let low = base_ms.min(cap_ms);
                let high = (self.prev_delay.as_millis() as u64)
                    .saturating_mul(3)
                    .clamp(low, cap_ms);
                low + ((high - low) as f64 * self.rng.next_f64()) as u64
            }
        };

        let delay = Duration::from_millis(delay_ms);
        self.prev_delay = delay;
        delay
    }

    /// 执行一次带重试的调用。
    ///
    /// `op` 收到的是当前是第几次尝试（从 1 开始），便于日志与幂等键。
    pub fn attempt<T, E, F, C>(
        &mut self,
        mut op: F,
        classify: C,
        sleeper: &mut dyn Sleeper,
    ) -> Result<T, RetryFailure<E>>
    where
        F: FnMut(u32) -> Result<T, E>,
        C: Fn(&E) -> RetryClass,
    {
        let mut attempt_no = 1;
        loop {
            match op(attempt_no) {
                Ok(value) => {
                    // 成功补令牌：桶会随着健康流量慢慢回满，而不是靠时间猜测
                    self.budget.refund();
                    return Ok(value);
                }
                Err(error) => {
                    if attempt_no >= self.policy.max_attempts.max(1) {
                        return Err(RetryFailure::Exhausted {
                            last: error,
                            attempts: attempt_no,
                        });
                    }

                    let hint = match classify(&error) {
                        RetryClass::Fatal => return Err(RetryFailure::Fatal(error)),
                        RetryClass::Retry => None,
                        RetryClass::RetryAfter(duration) => Some(duration),
                    };

                    // 先花预算再睡：预算不足时立即返回，不浪费一次等待
                    if !self.budget.try_spend() {
                        return Err(RetryFailure::BudgetExhausted {
                            last: error,
                            attempts: attempt_no,
                        });
                    }

                    let planned = self.planned_delay(attempt_no);
                    let wait = match hint {
                        Some(hint) => planned.max(hint),
                        None => planned,
                    };
                    sleeper.sleep(wait);
                    attempt_no += 1;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(jitter: Jitter) -> RetryPolicy {
        RetryPolicy {
            max_attempts: 5,
            base: Duration::from_millis(100),
            cap: Duration::from_millis(1000),
            jitter,
            budget: BudgetConfig {
                capacity: 100.0,
                refund_per_success: 1.0,
            },
        }
    }

    #[test]
    fn exponential_growth_without_jitter() {
        let mut r = RequestRetrier::with_seed(policy(Jitter::None), 1);
        let delays: Vec<u64> = (1..=4)
            .map(|i| r.planned_delay(i).as_millis() as u64)
            .collect();
        assert_eq!(delays, vec![100, 200, 400, 800]);
    }

    #[test]
    fn cap_stops_the_curve() {
        let mut r = RequestRetrier::with_seed(policy(Jitter::None), 1);
        assert_eq!(r.planned_delay(10).as_millis(), 1000);
    }

    #[test]
    fn full_jitter_stays_within_the_envelope() {
        let mut r = RequestRetrier::with_seed(policy(Jitter::Full), 42);
        for i in 1..=6 {
            let delay = r.planned_delay(i).as_millis() as u64;
            let envelope = (100u64 << (i - 1)).min(1000);
            assert!(
                delay <= envelope,
                "第 {i} 次 {delay}ms 超出上限 {envelope}ms"
            );
        }
    }

    #[test]
    fn decorrelated_jitter_never_goes_below_base() {
        let mut r = RequestRetrier::with_seed(policy(Jitter::Decorrelated), 7);
        for i in 1..=6 {
            let delay = r.planned_delay(i).as_millis() as u64;
            assert!(delay >= 100, "第 {i} 次 {delay}ms 低于基础值");
            assert!(delay <= 1000, "第 {i} 次 {delay}ms 超过上限");
        }
    }

    #[test]
    fn same_seed_same_curve() {
        let a: Vec<u128> = {
            let mut r = RequestRetrier::with_seed(policy(Jitter::Full), 12345);
            (1..=5).map(|i| r.planned_delay(i).as_millis()).collect()
        };
        let b: Vec<u128> = {
            let mut r = RequestRetrier::with_seed(policy(Jitter::Full), 12345);
            (1..=5).map(|i| r.planned_delay(i).as_millis()).collect()
        };
        assert_eq!(a, b);
    }

    #[test]
    fn succeeds_after_transient_failures() {
        let mut r = RequestRetrier::with_seed(policy(Jitter::None), 1);
        let mut sleeper = RecordingSleeper::default();
        let mut calls = 0;

        let result: Result<u32, RetryFailure<&str>> = r.attempt(
            |_attempt| {
                calls += 1;
                if calls < 3 {
                    Err("timeout")
                } else {
                    Ok(7)
                }
            },
            |_| RetryClass::Retry,
            &mut sleeper,
        );

        assert_eq!(result, Ok(7));
        assert_eq!(calls, 3);
        assert_eq!(
            sleeper.slept,
            vec![Duration::from_millis(100), Duration::from_millis(200)]
        );
    }

    #[test]
    fn exhausts_after_max_attempts() {
        let mut r = RequestRetrier::with_seed(policy(Jitter::None), 1);
        let mut sleeper = NoopSleeper;
        let result: Result<(), RetryFailure<&str>> =
            r.attempt(|_| Err("boom"), |_| RetryClass::Retry, &mut sleeper);
        assert_eq!(
            result,
            Err(RetryFailure::Exhausted {
                last: "boom",
                attempts: 5
            })
        );
    }

    #[test]
    fn fatal_error_is_not_retried() {
        let mut r = RequestRetrier::with_seed(policy(Jitter::None), 1);
        let mut sleeper = RecordingSleeper::default();
        let mut calls = 0;
        let result: Result<(), RetryFailure<u16>> = r.attempt(
            |_| {
                calls += 1;
                Err(401)
            },
            |_| RetryClass::Fatal,
            &mut sleeper,
        );
        assert_eq!(result, Err(RetryFailure::Fatal(401)));
        assert_eq!(calls, 1);
        assert!(sleeper.slept.is_empty());
    }

    #[test]
    fn respects_server_retry_after_over_planned_delay() {
        let mut r = RequestRetrier::with_seed(policy(Jitter::None), 1);
        let mut sleeper = RecordingSleeper::default();
        let _: Result<(), RetryFailure<&str>> = r.attempt(
            |_| Err("429"),
            |_| RetryClass::RetryAfter(Duration::from_secs(3)),
            &mut sleeper,
        );
        // 计划 100/200/400/800ms，全部被 3s 顶替
        assert_eq!(sleeper.slept.len(), 4);
        assert!(sleeper.slept.iter().all(|d| *d == Duration::from_secs(3)));
    }

    #[test]
    fn budget_runs_out_before_attempts_do() {
        let mut p = policy(Jitter::None);
        p.max_attempts = 100;
        p.budget = BudgetConfig {
            capacity: 2.0,
            refund_per_success: 0.0,
        };
        let mut r = RequestRetrier::with_seed(p, 1);
        let mut sleeper = NoopSleeper;

        let result: Result<(), RetryFailure<&str>> =
            r.attempt(|_| Err("down"), |_| RetryClass::Retry, &mut sleeper);

        match result {
            Err(RetryFailure::BudgetExhausted { attempts, .. }) => assert_eq!(attempts, 3),
            other => panic!("应当因预算耗尽而停止，实际 {other:?}"),
        }
        assert_eq!(r.budget_tokens(), 0.0);
    }

    #[test]
    fn success_refills_the_bucket() {
        let mut p = policy(Jitter::None);
        p.budget = BudgetConfig {
            capacity: 4.0,
            refund_per_success: 2.0,
        };
        let mut r = RequestRetrier::with_seed(p, 1);
        let mut sleeper = NoopSleeper;
        let mut calls = 0;

        let _: Result<(), RetryFailure<&str>> = r.attempt(
            |_| {
                calls += 1;
                if calls < 2 {
                    Err("blip")
                } else {
                    Ok(())
                }
            },
            |_| RetryClass::Retry,
            &mut sleeper,
        );

        // 4 - 1 消耗 + 2 补回 = 5，但不超过容量 4
        assert_eq!(r.budget_tokens(), 4.0);
    }

    #[test]
    fn single_attempt_policy_never_retries() {
        let mut p = policy(Jitter::None);
        p.max_attempts = 1;
        let mut r = RequestRetrier::with_seed(p, 1);
        let mut sleeper = RecordingSleeper::default();
        let result: Result<(), RetryFailure<&str>> =
            r.attempt(|_| Err("once"), |_| RetryClass::Retry, &mut sleeper);
        assert_eq!(
            result,
            Err(RetryFailure::Exhausted {
                last: "once",
                attempts: 1
            })
        );
        assert!(sleeper.slept.is_empty());
    }
}
