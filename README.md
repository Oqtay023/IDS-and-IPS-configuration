# Inline IDS/IPS Lab with Suricata

A small virtual lab where an Ubuntu Server acts as a routed gateway running Suricata. Attacks from Kali must cross the gateway to reach a Windows target, so they can be detected (IDS mode) and blocked (IPS mode).

## Architecture

```
 Kali (attacker)            Ubuntu Server 24.04 (gateway + Suricata)            Windows (target)
 192.168.10.10  ---- ATTACK-NET ----  enp0s3 192.168.10.1 | 192.168.20.1 enp0s8  ---- PROTECTED-NET ----  192.168.20.10
                                       (enp0s9: NAT/DHCP for internet access)
```

| Machine | Role | Network | IP |
|---|---|---|---|
| Kali Linux | Attacker | ATTACK-NET | 192.168.10.10 (temporary) |
| Ubuntu Server 24.04 | Gateway, Suricata IDS/IPS | ATTACK-NET + PROTECTED-NET (+ NAT) | 192.168.10.1 / 192.168.20.1 |
| Windows | Protected target | PROTECTED-NET | 192.168.20.10 |

All lab links are VirtualBox Internal Networks. Kali sits outside the protected network on purpose: every attack is forced through the gateway, where Suricata can see it.

## 1. Network setup

Ubuntu static IPs (`/etc/netplan/50-cloud-init.yaml`):

```yaml
network:
  version: 2
  ethernets:
    enp0s3:
      addresses: [192.168.10.1/24]
    enp0s8:
      addresses: [192.168.20.1/24]
    enp0s9:
      dhcp4: true
```

```bash
sudo chmod 600 /etc/netplan/50-cloud-init.yaml
sudo netplan try
sudo sysctl -w net.ipv4.ip_forward=1
echo 'net.ipv4.ip_forward=1' | sudo tee /etc/sysctl.d/99-forwarding.conf
```

Windows: gateway `192.168.20.1`, and allow ICMP in the firewall so ping tests work:

```
netsh advfirewall firewall add rule name="Allow ICMPv4 In" protocol=icmpv4:8,any dir=in action=allow
```

Kali (temporary, easy to undo):

```bash
sudo ip addr add 192.168.10.10/24 dev eth0
sudo ip route add 192.168.20.0/24 via 192.168.10.1
```

Verify: `ping -c 3 192.168.20.10` from Kali.

![Netplan config on Ubuntu](screenshots/01-netplan-config.png)

## 2. IDS mode

```bash
sudo apt update && sudo apt install -y suricata
sudo suricata-update
sudo sed -i 's/interface: eth0/interface: enp0s3/' /etc/suricata/suricata.yaml
# set HOME_NET: "[192.168.20.0/24]" in /etc/suricata/suricata.yaml
sudo suricata -T -c /etc/suricata/suricata.yaml     # validate config
sudo systemctl restart suricata
```

![Suricata service running](screenshots/02-suricata-service-status.png)

Custom rules go in `/var/lib/suricata/rules/local.rules`, listed under `rule-files:` in `suricata.yaml`:

```
alert icmp any any -> $HOME_NET any (msg:"LAB ICMP ping to protected net"; itype:8; sid:1000001; rev:1;)
alert tcp any any -> $HOME_NET any (msg:"LAB POSSIBLE TCP SYN PORT SCAN"; flags:S; threshold: type both, track by_src, count 20, seconds 5; sid:1000002; rev:1;)
alert tcp any any -> $HOME_NET any (msg:"LAB POSSIBLE TCP NULL SCAN"; flags:0; threshold: type both, track by_src, count 20, seconds 5; sid:1000003; rev:1;)
alert tcp any any -> $HOME_NET any (msg:"LAB POSSIBLE TCP XMAS SCAN"; flags:FPU; threshold: type both, track by_src, count 20, seconds 5; sid:1000004; rev:1;)
alert tcp any any -> $HOME_NET 3389 (msg:"LAB POSSIBLE RDP BRUTE FORCE"; flags:S; threshold: type both, track by_src, count 5, seconds 60; sid:1000005; rev:1;)
alert tcp any any -> $HOME_NET 445 (msg:"LAB POSSIBLE SMB PROBING"; flags:S; threshold: type both, track by_src, count 5, seconds 60; sid:1000006; rev:1;)
```

Starting with a single ICMP rule, then adding the rest:

![First rule](screenshots/03-first-rule-icmp.png)
![Rules file in nano](screenshots/04-local-rules-nano.png)
![All six rules loaded](screenshots/05-local-rules-all-six.png)

### Attacks and results

| Attack (from Kali) | Rule | Result |
|---|---|---|
| `ping -c 3 192.168.20.10` | 1000001 | Alert |
| `sudo nmap -sS -Pn -F 192.168.20.10` | 1000002 | Alert |
| `sudo nmap -sN -Pn -F 192.168.20.10` | 1000003 | Alert |
| `sudo nmap -sX -Pn -F 192.168.20.10` | 1000004 | Alert |
| 8x `nc -zv -w1 192.168.20.10 3389` | 1000005 | Alert |
| 8x `nc -zv -w1 192.168.20.10 445` | 1000006 | Alert |

Alerts are read from `/var/log/suricata/fast.log`.

ICMP alerts (my rule 1000001 plus the stock ET/GPL ICMP rule):

![ICMP alerts](screenshots/06-icmp-alerts-tail.png)
![ICMP alerts filtered](screenshots/07-icmp-alerts-grep.png)

Alerts from every custom rule (SYN, NULL, XMAS scans, RDP, SMB):

![All IDS alerts](screenshots/08-ids-alerts-all-rules.png)

Scan from Kali in IDS mode (the target's ports show as filtered):

![Nmap in IDS mode](screenshots/09-kali-nmap-ids-mode.png)

## 3. IPS mode

Traffic crossing the gateway is sent to Suricata through NFQUEUE, so `drop` rules can block it:

```bash
sudo systemctl stop suricata
sudo iptables -I FORWARD -j NFQUEUE --queue-num 0 --queue-bypass
sudo suricata -c /etc/suricata/suricata.yaml -q 0 -D
```

Drop rules (in `local.rules`):

```
drop tcp any any -> $HOME_NET any (msg:"LAB DROPPING SYN SCAN"; flags:S; detection_filter: track by_src, count 20, seconds 5; sid:1000012; rev:1;)
drop tcp any any -> $HOME_NET any (msg:"LAB DROP NULL SCAN"; flags:0; sid:1000013; rev:1;)
drop tcp any any -> $HOME_NET any (msg:"LAB DROP XMAS SCAN"; flags:FPU; sid:1000014; rev:1;)
drop tcp any any -> $HOME_NET 3389 (msg:"LAB DROP RDP BURST"; flags:S; detection_filter: track by_src, count 5, seconds 60; sid:1000015; rev:1;)
drop tcp any any -> $HOME_NET 445 (msg:"LAB DROP SMB BURST"; flags:S; detection_filter: track by_src, count 5, seconds 60; sid:1000016; rev:1;)
```

Result: an Nmap SYN scan from Kali was dropped, and `fast.log` shows `[Drop]` entries.

Scan from Kali with IPS on:

![Nmap in IPS mode](screenshots/10-kali-nmap-ips-mode.png)

The attacker's output looks the same in both modes (ports show as filtered), so the proof of blocking is on the gateway. Suricata logs each dropped packet as `[Drop]`:

![Drop logs](screenshots/11-ips-drop-logs.png)

To undo IPS mode: `sudo iptables -D FORWARD -j NFQUEUE --queue-num 0 --queue-bypass && sudo pkill suricata` (or reboot).

## Status

| Item | Status |
|---|---|
| IDS rules 1000001 to 1000006 | Verified with attacks from Kali |
| IPS drop rule 1000012 (SYN scan) | Verified end to end |
| Drop rules 1000013 to 1000016 | Written and syntax-checked, not yet attack-tested |

## Troubleshooting notes

- **Interrupted Suricata install:** fixed with `sudo dpkg --configure -a` and `sudo apt -f install`.
- **Suricata failed to start:** found the cause with `systemctl status suricata` and `suricata.log`; the config still pointed at `eth0`.
- **Rule syntax errors:** caught with `suricata -T` before reloading.
- **Lost internet on the gateway:** added a third NAT adapter (`enp0s9`) with DHCP so package installs work.
- **Stale PID file after killing Suricata:** removed `/var/run/suricata.pid` before restarting.

## Limitations

- Suricata only sees traffic that crosses the gateway. A host inside PROTECTED-NET can bypass it.
- Rules match simple TCP flag patterns and thresholds; slow or unusual scans may evade them.
- IPS mode is manual and does not survive a reboot (the iptables rule and the `-q 0` process are not persistent).

## Next steps

- Attack-test drop rules 1000013 to 1000016.
- Make IPS mode persistent (systemd unit and saved iptables rules).
- Add web attack rules and a slow-scan test (`nmap -T1`).
- Ship `eve.json` to a SIEM (ELK or Wazuh) and map rules to MITRE ATT&CK.
