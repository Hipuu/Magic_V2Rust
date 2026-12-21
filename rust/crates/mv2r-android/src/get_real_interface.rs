//! Pure network-selection logic of `GetRealInterface.java` (root mode,
//! upstream "Auto").
//!
//! `android.net.ConnectivityManager` calls are separated from the scoring:
//! callers collect one [`NetworkCandidate`] per `Network` and call
//! [`find_best_interface`]. The scoring and the strict `>` comparison
//! (first network wins ties) match `GetRealInterface.score` / `find`.

/// The `NetworkCapabilities` bits `score` looks at.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NetworkCandidate<'a> {
    pub interface_name: Option<&'a str>,
    pub capabilities_present: bool,
    pub link_properties_present: bool,
    pub transport_vpn: bool,
    pub transport_ethernet: bool,
    pub transport_wifi: bool,
    pub transport_cellular: bool,
    pub capability_internet: bool,
    pub capability_not_restricted: bool,
    pub capability_validated: bool,
    /// `network.equals(activeNetwork)`.
    pub is_active: bool,
}

/// `GetRealInterface.score`: higher is better; -1 = not usable (VPN,
/// IMS/MMS without INTERNET, no capabilities/link properties/interface).
pub fn score(c: &NetworkCandidate<'_>) -> i32 {
    if !c.capabilities_present
        || !c.link_properties_present
        || c.interface_name.is_none()
        || c.transport_vpn
        || !c.capability_internet
        || !c.capability_not_restricted
    {
        return -1;
    }
    let mut s = 0;
    if c.capability_validated {
        s += 100;
    }
    if c.is_active {
        s += 50;
    }
    if c.transport_ethernet {
        s += 30;
    } else if c.transport_wifi {
        s += 20;
    } else if c.transport_cellular {
        s += 10;
    }
    s
}

/// `GetRealInterface.find` over collected candidates: the interface name of
/// the highest-scoring usable network, or `""` when there is none.
pub fn find_best_interface(candidates: &[NetworkCandidate<'_>]) -> String {
    let mut best = "";
    let mut best_score = -1;
    for c in candidates {
        let s = score(c);
        if s > best_score {
            best_score = s;
            // score() >= 0 guarantees an interface name is present.
            best = c.interface_name.unwrap_or("");
        }
    }
    best.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base<'a>(iface: &'a str) -> NetworkCandidate<'a> {
        NetworkCandidate {
            interface_name: Some(iface),
            capabilities_present: true,
            link_properties_present: true,
            capability_internet: true,
            capability_not_restricted: true,
            ..Default::default()
        }
    }

    #[test]
    fn scoring_weights_match_get_real_interface() {
        let mut c = base("wlan0");
        assert_eq!(score(&c), 0);
        c.capability_validated = true;
        assert_eq!(score(&c), 100);
        c.is_active = true;
        assert_eq!(score(&c), 150);
        c.transport_wifi = true;
        assert_eq!(score(&c), 170);
        c.transport_ethernet = true; // ethernet wins over wifi
        assert_eq!(score(&c), 180);
        c.transport_cellular = true;
        assert_eq!(score(&c), 180);
        c.transport_wifi = false;
        c.transport_ethernet = false;
        assert_eq!(score(&c), 160);
    }

    #[test]
    fn unusable_networks_score_minus_one() {
        let mut c = base("tun0");
        c.transport_vpn = true;
        assert_eq!(score(&c), -1);
        let mut c = base("ccmni0");
        c.capability_internet = false;
        assert_eq!(score(&c), -1);
        let mut c = base("ccmni0");
        c.capability_not_restricted = false;
        assert_eq!(score(&c), -1);
        let mut c = base("wlan0");
        c.interface_name = None;
        assert_eq!(score(&c), -1);
        let mut c = base("wlan0");
        c.capabilities_present = false;
        assert_eq!(score(&c), -1);
        let mut c = base("wlan0");
        c.link_properties_present = false;
        assert_eq!(score(&c), -1);
    }

    #[test]
    fn find_picks_highest_score_and_first_on_ties() {
        let mut vpn = base("tun0");
        vpn.transport_vpn = true;
        vpn.capability_validated = true;
        let mut ims = base("ccmni1");
        ims.capability_internet = false;
        let mut cell = base("rmnet0");
        cell.transport_cellular = true;
        let mut wifi = base("wlan0");
        wifi.transport_wifi = true;
        wifi.capability_validated = true;
        assert_eq!(find_best_interface(&[vpn, ims, cell, wifi]), "wlan0");

        // Same score: the first candidate is kept (strict >).
        let a = base("eth0");
        let b = base("eth1");
        assert_eq!(find_best_interface(&[a, b]), "eth0");
        assert_eq!(find_best_interface(&[b, a]), "eth1");

        // Active network breaks a tie (validated false, wifi 20 vs wifi+active 70).
        let idle = base("wlan0");
        let mut active = base("wlan1");
        active.is_active = true;
        assert_eq!(find_best_interface(&[idle, active]), "wlan1");

        assert_eq!(find_best_interface(&[]), "");
        let mut bad = base("tun0");
        bad.transport_vpn = true;
        assert_eq!(find_best_interface(&[bad]), "");
    }
}
