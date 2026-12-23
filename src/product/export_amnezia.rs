//! AmneziaWG client artifact rendering (Linux optional dataplane).

use super::export::{
    render_config_template, render_full_config, ArtifactError, ClientConfigMaterial, SecretArtifact,
};
use crate::domain::AmneziaInterfaceProfile;

pub struct AmneziaClientConfigMaterial {
    pub base: ClientConfigMaterial,
    pub profile: AmneziaInterfaceProfile,
}

/// Renders a standard-layout config with Amnezia obfuscation keys for Amnezia clients only.
pub fn render_amnezia_client_artifact(
    material: &AmneziaClientConfigMaterial,
) -> Result<SecretArtifact, ArtifactError> {
    let base_artifact = match &material.base.private_key {
        Some(key) => render_full_config(&material.base, key)?,
        None => render_config_template(&material.base)?,
    };
    let mut text = base_artifact.expose().to_owned();
    let profile = &material.profile;
    text.push_str(&format!("\nJc = {}\n", profile.junk_packet_count));
    text.push_str(&format!("Jmin = {}\n", profile.junk_packet_min_size));
    text.push_str(&format!("Jmax = {}\n", profile.junk_packet_max_size));
    text.push_str(&format!("S1 = {}\n", profile.init_packet_junk_size));
    text.push_str(&format!("S2 = {}\n", profile.response_packet_junk_size));
    text.push_str(&format!("S3 = {}\n", profile.cookie_reply_packet_junk_size));
    text.push_str(&format!("S4 = {}\n", profile.transport_packet_junk_size));
    text.push_str(&format!("H1 = {}\n", profile.init_header));
    text.push_str(&format!("H2 = {}\n", profile.response_header));
    text.push_str(&format!("H3 = {}\n", profile.cookie_header));
    text.push_str(&format!("H4 = {}\n", profile.transport_header));
    SecretArtifact::from_bounded_string(text, super::export::MAX_CLIENT_CONFIG_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::generate_keypair;
    use crate::product::export::ClientConfigMaterial;
    use ipnet::IpNet;
    use std::net::Ipv4Addr;

    #[test]
    fn wireguard_export_has_no_amnezia_keys() {
        let key = generate_keypair().unwrap();
        let material = ClientConfigMaterial {
            private_key: Some(key.private_key.clone()),
            address: Ipv4Addr::new(10, 8, 0, 2).into(),
            ipv6_address: None,
            dns_servers: Vec::new(),
            server_public_key: key.public_key.clone(),
            preshared_key: None,
            mtu: None,
            endpoint: "vpn.example.com:51820".into(),
            allowed_ips: vec!["0.0.0.0/0".parse::<IpNet>().unwrap().into()],
            keepalive_seconds: None,
        };
        let wg = super::super::export::render_client_artifact(&material).unwrap();
        let text = wg.expose();
        // Match Amnezia UAPI keys only; base64 material can contain those letters as substrings.
        assert!(!text.contains("\nJc = "));
        assert!(!text.contains("\nS1 = "));
    }

    #[test]
    fn amnezia_export_includes_profile_keys() {
        let key = generate_keypair().unwrap();
        let material = AmneziaClientConfigMaterial {
            base: ClientConfigMaterial {
                private_key: Some(key.private_key),
                address: Ipv4Addr::new(10, 9, 0, 2).into(),
                ipv6_address: None,
                dns_servers: Vec::new(),
                server_public_key: key.public_key,
                preshared_key: None,
                mtu: None,
                endpoint: "vpn.example.com:51821".into(),
                allowed_ips: vec!["0.0.0.0/0".parse::<IpNet>().unwrap().into()],
                keepalive_seconds: None,
            },
            profile: AmneziaInterfaceProfile::recommended(),
        };
        let awg = render_amnezia_client_artifact(&material).unwrap();
        let text = awg.expose();
        assert!(text.contains("Jc = 4"));
        assert!(text.contains("H4 = 400"));
    }
}
