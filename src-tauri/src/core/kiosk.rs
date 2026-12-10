//! kiosk 状态机：引用计数 + 焦点熔断 + 会话超时 + 逃生通道。
//!
//! # 为什么需要状态机而不是几个 bool
//!
//! "进入强制模式"这件事有三个来源会同时想要它：本地 UI 的按钮、某个正在走的流程、
//! 以及策略下发。任何一个来源退出，都不该把别人的坑一起拔掉——所以要引用计数。
//!
//! 但引用计数只解决"谁在持有"，解决不了"持有期间出事了怎么办"：
//! 焦点被别的窗口抢走、用户在模式里迷路、会话卡死不结束。
//! 所以还需要三条独立的安全线：熔断、超时、逃生。
//!
//! # 三条线的分工
//!
//! - **熔断**：焦点反复丢失 = 有人在拿 Alt+Tab 撬，或者窗口被遮挡。累计到阈值就自己退出，
//!   而不是一直和用户抢前台——一个"拒绝退出"的全屏窗口，会被安全软件当成恶意行为。
//! - **超时**：进入时给一个最长存活时间。定时器负责 tick，到点自己退。
//!   没有这一条，第一天挂机会变成第二天上班时还卡着。
//! - **逃生**：用户明确要求退出时，无条件放行，不留冷却、不留计数。
//!   安全机制必须有一个"人永远能出去"的出口，否则它就是恶意软件。
//!
//! # generation 是做什么的
//!
//! 每次进入/退出/熔断都让 generation 自增。调用方拿着旧 generation 的异步回调
//! （比如"3 秒后恢复窗口"）回来时，比对一下就知道自己属于上一轮，直接丢弃。
//! 没有这个计数，快速进出会让旧的 restore 覆盖新的状态——这是这类功能最常见的 bug。

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

/// 谁在请求保持 kiosk。用枚举而不是字符串：拼错的来源名在编译期就挂，不会变成运行时幽灵。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Holder {
    /// 本地 UI 主动发起
    Ui,
    /// 某个正在执行的流程需要独占前台
    Flow,
    /// 系统策略下发
    Policy,
}

#[derive(Debug, Clone)]
pub struct KioskConfig {
    /// 失焦后在这么短时间内回来，视为误触，不计违规
    pub focus_grace: Duration,
    /// 时间窗内累计丢焦到这么多次就熔断
    pub strike_limit: u32,
    /// 违规计数的统计窗口：窗口外的旧记录会被丢掉
    pub strike_window: Duration,
    /// 单次进入的最长存活时间
    pub session_timeout: Duration,
    /// 熔断后的冷却期，期间拒绝再次进入（防止"熔断→重试→再熔断"的死循环）
    pub cooldown: Duration,
}

impl Default for KioskConfig {
    fn default() -> Self {
        Self {
            focus_grace: Duration::from_millis(1500),
            strike_limit: 3,
            strike_window: Duration::from_secs(60),
            session_timeout: Duration::from_secs(3600),
            cooldown: Duration::from_secs(5),
        }
    }
}

/// 拒绝进入的原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deny {
    Cooldown { remaining: Duration },
}

/// 状态机的输出。注意它只描述"发生了什么"，副作用由调用方按需执行。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transition {
    /// 首次进入，generation 是本轮编号
    Entered {
        generation: u64,
    },
    /// 已经处于激活状态，本次只是增加了一个持有者
    AlreadyActive,
    Denied(Deny),
    /// 最后一个持有者退出，应当恢复窗口
    Left {
        generation: u64,
    },
    /// 还有别的持有者，不能恢复
    StillHeld {
        remaining: usize,
    },
    /// 记了一次违规，还没到熔断阈值
    WarnFocus {
        strikes_left: u32,
    },
    /// 失焦后很快回来，这次违规被豁免
    StrikeForgiven,
    /// 熔断：已强制退出，进入冷却
    Tripped {
        generation: u64,
    },
    /// 会话超时：已强制退出
    TimedOut {
        generation: u64,
    },
    /// 当前没有任何状态变化需要处理
    Idle,
}

pub struct KioskMachine {
    config: KioskConfig,
    holders: BTreeSet<Holder>,
    entered_at: Option<Instant>,
    strikes: Vec<Instant>,
    cooldown_until: Option<Instant>,
    generation: u64,
}

impl KioskMachine {
    pub fn new(config: KioskConfig) -> Self {
        Self {
            config,
            holders: BTreeSet::new(),
            entered_at: None,
            strikes: Vec::new(),
            cooldown_until: None,
            generation: 0,
        }
    }

    pub fn is_active(&self) -> bool {
        self.entered_at.is_some()
    }

    pub fn holder_count(&self) -> usize {
        self.holders.len()
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn cooldown_remaining(&self, now: Instant) -> Option<Duration> {
        self.cooldown_until
            .and_then(|until| until.checked_duration_since(now))
    }

    /// 请求进入。同一个 Holder 重复调用是幂等的，不会把计数加两次。
    pub fn enter(&mut self, holder: Holder, now: Instant) -> Transition {
        if let Some(until) = self.cooldown_until {
            if now < until {
                return Transition::Denied(Deny::Cooldown {
                    remaining: until - now,
                });
            }
            // 冷却结束，清掉标记；下一轮的 strike 从零开始
            self.cooldown_until = None;
        }

        if self.entered_at.is_some() {
            self.holders.insert(holder);
            return Transition::AlreadyActive;
        }

        self.holders.insert(holder);
        self.entered_at = Some(now);
        self.strikes.clear();
        self.generation += 1;
        Transition::Entered {
            generation: self.generation,
        }
    }

    /// 释放某个持有者。只有最后一个持有者退出时才算真的结束。
    pub fn leave(&mut self, holder: Holder) -> Transition {
        if self.entered_at.is_none() {
            return Transition::Idle;
        }
        if !self.holders.remove(&holder) {
            // 没持有过就释放，属于调用方时序问题，按"无变化"处理，不制造假的 Left
            return Transition::StillHeld {
                remaining: self.holders.len(),
            };
        }
        if self.holders.is_empty() {
            self.entered_at = None;
            self.strikes.clear();
            Transition::Left {
                generation: self.generation,
            }
        } else {
            Transition::StillHeld {
                remaining: self.holders.len(),
            }
        }
    }

    /// 焦点丢失。累计到阈值就熔断退出。
    pub fn on_focus_lost(&mut self, now: Instant) -> Transition {
        if self.entered_at.is_none() {
            return Transition::Idle;
        }

        let window = self.config.strike_window;
        self.strikes
            .retain(|at| now.saturating_duration_since(*at) <= window);
        self.strikes.push(now);

        if self.strikes.len() as u32 >= self.config.strike_limit {
            self.holders.clear();
            self.entered_at = None;
            self.strikes.clear();
            self.generation += 1;
            self.cooldown_until = Some(now + self.config.cooldown);
            return Transition::Tripped {
                generation: self.generation,
            };
        }

        Transition::WarnFocus {
            strikes_left: self.config.strike_limit - self.strikes.len() as u32,
        }
    }

    /// 焦点回来了。宽限期内回来则撤销刚记下的那次违规。
    pub fn on_focus_gained(&mut self, now: Instant) -> Transition {
        if self.entered_at.is_none() {
            return Transition::Idle;
        }
        match self.strikes.last().copied() {
            Some(last) if now.saturating_duration_since(last) <= self.config.focus_grace => {
                self.strikes.pop();
                Transition::StrikeForgiven
            }
            _ => Transition::Idle,
        }
    }

    /// 定时器 heartbeat。只负责判断会话是否超时。
    pub fn tick(&mut self, now: Instant) -> Transition {
        let Some(entered_at) = self.entered_at else {
            return Transition::Idle;
        };
        if now.saturating_duration_since(entered_at) < self.config.session_timeout {
            return Transition::Idle;
        }

        self.holders.clear();
        self.entered_at = None;
        self.strikes.clear();
        self.generation += 1;
        Transition::TimedOut {
            generation: self.generation,
        }
    }

    /// 逃生通道：无条件退出，不记违规、不进冷却。
    /// 用户按下快捷键的那一刻，优先级高于任何策略。
    pub fn force_release(&mut self, _now: Instant) -> Transition {
        if self.entered_at.is_none() {
            return Transition::Idle;
        }
        self.holders.clear();
        self.entered_at = None;
        self.strikes.clear();
        self.cooldown_until = None;
        self.generation += 1;
        Transition::Left {
            generation: self.generation,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn machine() -> KioskMachine {
        KioskMachine::new(KioskConfig::default())
    }

    /// 用固定起点 + 偏移，测试可以完全脱离真实时钟。
    fn t(base: Instant, ms: u64) -> Instant {
        base + Duration::from_millis(ms)
    }

    #[test]
    fn enter_starts_and_counts_generation() {
        let base = Instant::now();
        let mut m = machine();
        assert_eq!(
            m.enter(Holder::Ui, t(base, 0)),
            Transition::Entered { generation: 1 }
        );
        assert!(m.is_active());
        assert_eq!(m.holder_count(), 1);
    }

    #[test]
    fn second_holder_does_not_restart_generation() {
        let base = Instant::now();
        let mut m = machine();
        m.enter(Holder::Ui, t(base, 0));
        assert_eq!(
            m.enter(Holder::Flow, t(base, 10)),
            Transition::AlreadyActive
        );
        assert_eq!(m.holder_count(), 2);
        assert_eq!(m.generation(), 1);
    }

    #[test]
    fn leave_waits_for_last_holder() {
        let base = Instant::now();
        let mut m = machine();
        m.enter(Holder::Ui, t(base, 0));
        m.enter(Holder::Flow, t(base, 0));
        assert_eq!(m.leave(Holder::Ui), Transition::StillHeld { remaining: 1 });
        assert_eq!(m.leave(Holder::Flow), Transition::Left { generation: 1 });
        assert!(!m.is_active());
    }

    #[test]
    fn leave_twice_is_idempotent() {
        let base = Instant::now();
        let mut m = machine();
        m.enter(Holder::Ui, t(base, 0));
        m.leave(Holder::Ui);
        assert_eq!(m.leave(Holder::Ui), Transition::Idle);
        assert!(!m.is_active());
    }

    #[test]
    fn focus_loss_warns_then_trips() {
        let base = Instant::now();
        let mut m = machine(); // strike_limit = 3
        m.enter(Holder::Ui, t(base, 0));

        assert_eq!(
            m.on_focus_lost(t(base, 100)),
            Transition::WarnFocus { strikes_left: 2 }
        );
        assert_eq!(
            m.on_focus_lost(t(base, 200)),
            Transition::WarnFocus { strikes_left: 1 }
        );
        assert_eq!(
            m.on_focus_lost(t(base, 300)),
            Transition::Tripped { generation: 2 }
        );
        assert!(!m.is_active());
        assert_eq!(m.holder_count(), 0);
    }

    #[test]
    fn quick_refocus_forgives_the_strike() {
        let base = Instant::now();
        let mut m = machine(); // focus_grace = 1500ms
        m.enter(Holder::Ui, t(base, 0));
        m.on_focus_lost(t(base, 100));
        assert_eq!(m.on_focus_gained(t(base, 900)), Transition::StrikeForgiven);
        // 违规被撤销，所以下一次丢焦仍然只是警告而不是熔断
        assert_eq!(
            m.on_focus_lost(t(base, 1200)),
            Transition::WarnFocus { strikes_left: 2 }
        );
    }

    #[test]
    fn slow_refocus_keeps_the_strike() {
        let base = Instant::now();
        let mut m = machine();
        m.enter(Holder::Ui, t(base, 0));
        m.on_focus_lost(t(base, 100));
        assert_eq!(m.on_focus_gained(t(base, 3000)), Transition::Idle);
        assert_eq!(
            m.on_focus_lost(t(base, 3100)),
            Transition::WarnFocus { strikes_left: 1 }
        );
    }

    #[test]
    fn strikes_outside_window_are_dropped() {
        let base = Instant::now();
        let mut m = machine(); // strike_window = 60s
        m.enter(Holder::Ui, t(base, 0));
        m.on_focus_lost(t(base, 100));
        m.on_focus_lost(t(base, 200));
        // 70 秒后再丢一次，前两次已出窗，不应熔断
        assert_eq!(
            m.on_focus_lost(t(base, 70_000)),
            Transition::WarnFocus { strikes_left: 2 }
        );
    }

    #[test]
    fn session_timeout_closes_the_session() {
        let base = Instant::now();
        let mut m = KioskMachine::new(KioskConfig {
            session_timeout: Duration::from_secs(10),
            ..KioskConfig::default()
        });
        m.enter(Holder::Ui, t(base, 0));
        assert_eq!(m.tick(t(base, 9_000)), Transition::Idle);
        assert_eq!(
            m.tick(t(base, 10_000)),
            Transition::TimedOut { generation: 2 }
        );
        assert!(!m.is_active());
    }

    #[test]
    fn tick_while_idle_is_noop() {
        let base = Instant::now();
        let mut m = machine();
        assert_eq!(m.tick(t(base, 100_000)), Transition::Idle);
    }

    #[test]
    fn cooldown_blocks_reentry_then_expires() {
        let base = Instant::now();
        let mut m = KioskMachine::new(KioskConfig {
            strike_limit: 1,
            cooldown: Duration::from_secs(5),
            ..KioskConfig::default()
        });
        m.enter(Holder::Ui, t(base, 0));
        m.on_focus_lost(t(base, 100)); // limit = 1，立刻熔断

        match m.enter(Holder::Ui, t(base, 1_000)) {
            Transition::Denied(Deny::Cooldown { remaining }) => {
                assert_eq!(remaining, Duration::from_millis(4_100));
            }
            other => panic!("应当被冷却拒绝，实际 {other:?}"),
        }
        assert_eq!(
            m.enter(Holder::Ui, t(base, 5_100)),
            Transition::Entered { generation: 3 }
        );
    }

    #[test]
    fn escape_hatch_releases_without_cooldown() {
        let base = Instant::now();
        let mut m = KioskMachine::new(KioskConfig {
            strike_limit: 1,
            cooldown: Duration::from_secs(30),
            ..KioskConfig::default()
        });
        m.enter(Holder::Ui, t(base, 0));
        m.enter(Holder::Policy, t(base, 10));
        assert_eq!(
            m.force_release(t(base, 500)),
            Transition::Left { generation: 2 }
        );
        // 逃生之后立刻可以再进入，没有冷却
        assert_eq!(
            m.enter(Holder::Ui, t(base, 600)),
            Transition::Entered { generation: 3 }
        );
    }

    #[test]
    fn escape_hatch_on_idle_is_noop() {
        let base = Instant::now();
        let mut m = machine();
        assert_eq!(m.force_release(t(base, 0)), Transition::Idle);
    }

    #[test]
    fn reentry_resets_strikes() {
        let base = Instant::now();
        let mut m = machine();
        m.enter(Holder::Ui, t(base, 0));
        m.on_focus_lost(t(base, 100));
        m.on_focus_lost(t(base, 200));
        m.leave(Holder::Ui);
        m.enter(Holder::Ui, t(base, 300));
        // 上一轮的两次违规不该带到新会话里
        assert_eq!(
            m.on_focus_lost(t(base, 400)),
            Transition::WarnFocus { strikes_left: 2 }
        );
    }
}
