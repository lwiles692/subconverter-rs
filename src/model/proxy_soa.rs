//! Struct-of-Arrays (SoA) hot-column projection for [`Proxy`] collections.
//!
//! Filtering, remark rewriting, emoji tagging, and proxy-group matching only
//! touch 6 small metadata columns instead of striding across all ~50 fields of
//! each `Proxy` struct, dramatically improving L1/L2 cache locality.

use crate::model::{Proxy, ProxyType};

/// Cache-friendly Struct-of-Arrays projection of proxy metadata columns.
#[derive(Debug, Clone, Default)]
pub struct ProxyTable {
    pub types: Vec<ProxyType>,
    pub group_ids: Vec<i32>,
    pub ports: Vec<u16>,
    pub remarks: Vec<String>,
    pub groups: Vec<String>,
    pub hostnames: Vec<String>,
    pub alive: Vec<bool>,
}

impl ProxyTable {
    /// Builds a contiguous SoA projection from an AoS slice of [`Proxy`] nodes.
    pub fn from_proxies(nodes: &[Proxy]) -> Self {
        let len = nodes.len();
        let mut table = Self {
            types: Vec::with_capacity(len),
            group_ids: Vec::with_capacity(len),
            ports: Vec::with_capacity(len),
            remarks: Vec::with_capacity(len),
            groups: Vec::with_capacity(len),
            hostnames: Vec::with_capacity(len),
            alive: Vec::with_capacity(len),
        };
        for p in nodes {
            table.types.push(p.proxy_type);
            table.group_ids.push(p.group_id);
            table.ports.push(p.port);
            table.remarks.push(p.remark.clone());
            table.groups.push(p.group.clone());
            table.hostnames.push(p.hostname.clone());
            table.alive.push(true);
        }
        table
    }

    /// Number of rows stored in the table.
    pub fn len(&self) -> usize {
        self.types.len()
    }

    /// Returns `true` when the table contains no rows.
    pub fn is_empty(&self) -> bool {
        self.types.is_empty()
    }

    /// Moves `remark` strings out of `nodes` into a contiguous SoA column (zero clones).
    pub fn take_remarks(nodes: &mut [Proxy]) -> Self {
        let len = nodes.len();
        let mut remarks = Vec::with_capacity(len);
        for p in nodes.iter_mut() {
            remarks.push(std::mem::take(&mut p.remark));
        }
        Self {
            remarks,
            alive: vec![true; len],
            ..Self::default()
        }
    }

    /// Moves `remarks` back into their owning [`Proxy`] entries (zero clones).
    pub fn restore_remarks(&mut self, nodes: &mut [Proxy]) {
        for (node, remark) in nodes.iter_mut().zip(self.remarks.iter_mut()) {
            std::mem::swap(&mut node.remark, remark);
        }
    }

    /// Writes mutated `remarks` back into the owning [`Proxy`] slice.
    pub fn sync_remarks_to(&self, nodes: &mut [Proxy]) {
        for (node, remark) in nodes.iter_mut().zip(self.remarks.iter()) {
            if node.remark != *remark {
                node.remark = remark.clone();
            }
        }
    }

    /// Filters `nodes` in-place using the contiguous `alive` bitmap, assigning
    /// sequential IDs and `group_id` to surviving nodes in `O(N)`.
    pub fn compact_into(&self, nodes: &mut Vec<Proxy>, group_id: i32) {
        let mut idx = 0usize;
        let mut next_id = 0u32;
        nodes.retain_mut(|node| {
            let keep = self.alive.get(idx).copied().unwrap_or(false);
            idx += 1;
            if keep {
                node.id = next_id;
                node.group_id = group_id;
                next_id += 1;
            }
            keep
        });
    }
}
