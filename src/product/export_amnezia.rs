//! AmneziaWG client artifact rendering (Linux optional dataplane).

use super::export::{
    render_config_template_with_interface_fields, render_full_config_with_interface_fields,
    ArtifactError, ClientConfigMaterial, SecretArtifact,
};
use crate::domain::AmneziaInterfaceProfile;

pub struct AmneziaClientConfigMaterial {
    pub base: ClientConfigMaterial,
    pub profile: AmneziaInterfaceProfile,
}

/// Renders a standard-layout config with Amnezia obfuscation keys inside the
/// [Interface] section for Amnezia clients only.
pub fn render_amnezia_client_artifact(
    material: &AmneziaClientConfigMaterial,
) -> Result<SecretArtifact, ArtifactError> {
    let profile = &material.profile;
    let fields = [
        ("Jc", profile.junk_packet_count.to_string()),
        ("Jmin", profile.junk_packet_min_size.to_string()),
        ("Jmax", profile.junk_packet_max_size.to_string()),
        ("S1", profile.init_packet_junk_size.to_string()),
        ("S2", profile.response_packet_junk_size.to_string()),
        ("S3", profile.cookie_reply_packet_junk_size.to_string()),
        ("S4", profile.transport_packet_junk_size.to_string()),
        ("H1", profile.init_header.to_string()),
        ("H2", profile.response_header.to_string()),
        ("H3", profile.cookie_header.to_string()),
        ("H4", profile.transport_header.to_string()),
    ];
    match &material.base.private_key {
        Some(key) => render_full_config_with_interface_fields(&material.base, key, &fields),
        None => render_config_template_with_interface_fields(&material.base, &fields),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::generate_keypair;
    use crate::product::export::ClientConfigMaterial;
    use ipnet::IpNet;
    use std::net::Ipv4Addr;

    fn material(private_key: Option<crate::domain::PrivateKey>) -> AmneziaClientConfigMaterial {
        let key = generate_keypair().unwrap();
        AmneziaClientConfigMaterial {
            base: ClientConfigMaterial {
                private_key,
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
        }
    }

    #[test]
    fn wireguard_export_has_no_amnezia_keys() {
        let full = material(Some(generate_keypair().unwrap().private_key));
        let wg = super::super::export::render_client_artifact(&full.base).unwrap();
        let text = wg.expose();
        // Match Amnezia UAPI keys only; base64 material can contain those letters as substrings.
        assert!(!text.contains("\nJc = "));
        assert!(!text.contains("\nS1 = "));
    }

    #[test]
    fn amnezia_export_places_profile_keys_inside_interface_section() {
        for private_key in [Some(generate_keypair().unwrap().private_key), None] {
            let awg = render_amnezia_client_artifact(&material(private_key)).unwrap();
            let text = awg.expose();
            let interface = text.find("[Interface]").unwrap();
            let peer = text.find("[Peer]").unwrap();
            for key in [
                "Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4",
            ] {
                let position = text
                    .find(&format!("\n{key} = "))
                    .unwrap_or_else(|| panic!("missing {key}"));
                assert!(position > interface, "{key} must follow [Interface]");
                assert!(position < peer, "{key} must precede [Peer]");
            }
        }
    }
}
