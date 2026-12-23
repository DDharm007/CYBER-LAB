use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use ipnet::IpNet;
use thiserror::Error;

use crate::models::TargetValidationResult;

pub const MAX_IPV4_HOSTS: usize = 256;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyError {
    #[error("Explicit target authorization confirmation is required")]
    AuthorizationRequired,
    #[error("Target must not be empty")]
    EmptyTarget,
    #[error("Invalid IP address or CIDR notation: {0}")]
    InvalidTarget(String),
    #[error("Target touches a blocked cloud metadata endpoint")]
    BlockedMetadataEndpoint,
    #[error("CIDR range exceeds maximum allowed host count ({MAX_IPV4_HOSTS})")]
    RangeTooLarge,
    #[error("Target is outside the configured authorized CIDR allowlist")]
    OutsideAllowlist,
}

#[derive(Debug, Clone)]
pub struct TargetPolicy {
    allowed_cidrs: Vec<IpNet>,
}

impl Default for TargetPolicy {
    fn default() -> Self {
        let defaults = [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "::1/128",
        ];
        let allowed_cidrs = defaults
            .iter()
            .filter_map(|cidr| IpNet::from_str(cidr).ok())
            .collect();
        Self { allowed_cidrs }
    }
}

impl TargetPolicy {
    pub fn from_cidrs(cidrs: &[String]) -> Result<Self, PolicyError> {
        let mut parsed = Vec::with_capacity(cidrs.len());
        for cidr in cidrs {
            let trimmed = cidr.trim();
            if trimmed.is_empty() {
                continue;
            }
            let net = IpNet::from_str(trimmed)
                .map_err(|_| PolicyError::InvalidTarget(trimmed.to_string()))?;
            parsed.push(net);
        }
        Ok(Self {
            allowed_cidrs: parsed,
        })
    }

    pub fn validate_target(
        &self,
        raw_target: &str,
        authorization_confirmed: bool,
    ) -> Result<TargetValidationResult, PolicyError> {
        if !authorization_confirmed {
            return Err(PolicyError::AuthorizationRequired);
        }

        let target = raw_target.trim();
        if target.is_empty() {
            return Err(PolicyError::EmptyTarget);
        }

        let net = if let Ok(ip) = IpAddr::from_str(target) {
            IpNet::from(ip)
        } else {
            IpNet::from_str(target).map_err(|_| PolicyError::InvalidTarget(target.to_string()))?
        };

        if contains_metadata_ip(&net) {
            return Err(PolicyError::BlockedMetadataEndpoint);
        }

        let host_count = match net {
            IpNet::V4(v4) => {
                let prefix = v4.prefix_len();
                if prefix < 24 {
                    return Err(PolicyError::RangeTooLarge);
                }
                1usize << (32 - prefix)
            }
            IpNet::V6(v6) => {
                let prefix = v6.prefix_len();
                if prefix < 120 {
                    return Err(PolicyError::RangeTooLarge);
                }
                1usize << (128 - prefix)
            }
        };

        let is_allowed = self
            .allowed_cidrs
            .iter()
            .any(|allowed| allowed.contains(&net));
        if !is_allowed {
            return Err(PolicyError::OutsideAllowlist);
        }

        Ok(TargetValidationResult {
            target: target.to_string(),
            allowed: true,
            expanded_host_count: host_count,
            reason: "Target validated against authorized CIDR policy".to_string(),
        })
    }
}

fn contains_metadata_ip(net: &IpNet) -> bool {
    let blocked_v4 = [
        Ipv4Addr::new(169, 254, 169, 254),
        Ipv4Addr::new(100, 100, 100, 200),
    ];
    let blocked_v6 = [Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)];

    match net {
        IpNet::V4(v4) => blocked_v4.iter().any(|ip| v4.contains(ip)),
        IpNet::V6(v6) => blocked_v6.iter().any(|ip| v6.contains(ip)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_authorized_private_single_ip_and_cidr() {
        let policy = TargetPolicy::default();
        let res = policy
            .validate_target("192.168.1.10", true)
            .expect("private IP should be allowed");
        assert!(res.allowed);
        assert_eq!(res.expanded_host_count, 1);

        let cidr_res = policy
            .validate_target("10.0.0.0/24", true)
            .expect("/24 private CIDR should be allowed");
        assert_eq!(cidr_res.expanded_host_count, 256);
    }

    #[test]
    fn rejects_without_confirmation() {
        let policy = TargetPolicy::default();
        assert_eq!(
            policy.validate_target("127.0.0.1", false),
            Err(PolicyError::AuthorizationRequired)
        );
    }

    #[test]
    fn rejects_cloud_metadata_endpoints() {
        let policy = TargetPolicy::from_cidrs(&["0.0.0.0/0".into(), "::/0".into()]).unwrap();
        assert_eq!(
            policy.validate_target("169.254.169.254", true),
            Err(PolicyError::BlockedMetadataEndpoint)
        );
        assert_eq!(
            policy.validate_target("fd00:ec2::254", true),
            Err(PolicyError::BlockedMetadataEndpoint)
        );
    }

    #[test]
    fn rejects_public_ip_outside_allowlist() {
        let policy = TargetPolicy::default();
        assert_eq!(
            policy.validate_target("8.8.8.8", true),
            Err(PolicyError::OutsideAllowlist)
        );
    }

    #[test]
    fn rejects_oversized_cidr_range() {
        let policy = TargetPolicy::default();
        assert_eq!(
            policy.validate_target("10.0.0.0/16", true),
            Err(PolicyError::RangeTooLarge)
        );
    }
}
