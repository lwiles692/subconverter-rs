//! Domain data models mirroring C++ `src/parser/config/proxy.h` and `src/config/`.

pub mod proxy;
pub mod proxy_group;
pub mod proxy_soa;
pub mod regmatch;
pub mod ruleset;

pub use proxy::{Proxy, ProxyType};
pub use proxy_group::{BalanceStrategy, ProxyGroupConfig, ProxyGroupType};
pub use proxy_soa::ProxyTable;
pub use regmatch::RegexMatchConfig;
pub use ruleset::{RulesetConfig, RulesetContent, RulesetType};
