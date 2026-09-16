# Network Monitoring & Watchdog

> Watchdog, capture engine, sensor, devices, flows, interfaces, incidents, defense and auto-isolation.

**151 endpoints** | Source: OpenAPI schema | Generator: `scripts/generate_readme.py`

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/auto-isolation/events` | Get auto-isolation event history |
| GET | `/api/auto-isolation/rules` | List all auto-isolation rules |
| GET | `/api/auto-isolation/rules/{name}` | Get a specific auto-isolation rule |
| POST | `/api/auto-isolation/rules/{name}/configure` | Configure an auto-isolation rule |
| POST | `/api/auto-isolation/rules/{name}/disable` | Disable an auto-isolation rule |
| POST | `/api/auto-isolation/rules/{name}/enable` | Enable an auto-isolation rule |
| GET | `/api/auto-isolation/stats` | Get auto-isolation statistics |
| GET | `/api/auto-isolation/status` | Get auto-isolation engine status |
| GET | `/api/auto-isolation/whitelist` | Get the auto-isolation whitelist |
| POST | `/api/auto-isolation/whitelist` | Add an IP to the auto-isolation whitelist |
| POST | `/api/auto-isolation/whitelist/remove` | Remove an IP from the whitelist |
| POST | `/api/behavior/observe` | Observe a connection for behavioral analysis |
| GET | `/api/behavior/profile/{ip}` | Get IP behavior profile |
| GET | `/api/behavior/signals` | Get behavioral signals |
| GET | `/api/behavior/stats` | Behavior analyzer statistics |
| GET | `/api/behavior/top-offenders` | IPs with most behavioral signals |
| POST | `/api/capture/demo` | Start demo packet capture (synthetic traffic) |
| GET | `/api/capture/feed` | Get captured packets (live feed) |
| GET | `/api/capture/packet/{packet_id}` | Get full packet details |
| POST | `/api/capture/pcap` | Replay packets from a PCAP file |
| GET | `/api/capture/rate-limit` | Get current rate limit configuration and stats |
| POST | `/api/capture/rate-limit` | Update rate limit configuration |
| POST | `/api/capture/rate-limit/preset` | Apply a rate limit preset |
| GET | `/api/capture/rate-limit/presets` | List rate limit preset configurations |
| POST | `/api/capture/rate-limit/reset` | Reset rate limit statistics |
| POST | `/api/capture/start` | Start real-time packet capture from network interface |
| GET | `/api/capture/status` | Packet capture status and stats |
| POST | `/api/capture/stop` | Stop packet capture |
| GET | `/api/dashboard/health` | Dashboard health check - lightweight subsystem probe |
| GET | `/api/defense/events` | Recent defense action events |
| POST | `/api/defense/inject-threat` | Inject test threat for demo |
| POST | `/api/defense/mode` | Set defense mode |
| POST | `/api/defense/start` | Start autonomous self-defense loop |
| GET | `/api/defense/status` | Self-defense loop status |
| POST | `/api/defense/stop` | Stop self-defense loop |
| GET | `/api/defense/trends` | Threat trend history |
| GET | `/api/filescan/extensions` | Get list of file extensions that are auto-scanned |
| GET | `/api/filescan/history` | Get file scan history |
| POST | `/api/filescan/scan` | Manually scan a file by URL or upload |
| GET | `/api/filescan/stats` | Get file scanning statistics |
| GET | `/api/filescan/transfers` | Get file transfers with sender/receiver IP tracking and risk scores |
| GET | `/api/firewall/audit` | Get firewall audit log |
| POST | `/api/firewall/block` | Block an IP via firewall rules |
| POST | `/api/firewall/quarantine` | Quarantine an IP via firewall rules |
| POST | `/api/firewall/rollback` | Rollback last firewall rule |
| GET | `/api/firewall/rules` | Get active firewall rules |
| GET | `/api/firewall/stats` | Get firewall statistics |
| POST | `/api/firewall/unblock` | Remove firewall block for an IP |
| GET | `/api/forensics/anomalies` | Detected anomaly windows |
| POST | `/api/forensics/export/{trace_id}` | Export forensic evidence |
| GET | `/api/forensics/report/{trace_id}` | Markdown forensic report |
| GET | `/api/forensics/stats` | Forensics engine statistics |
| GET | `/api/forensics/timeline` | Full forensic timeline |
| GET | `/api/forensics/trace/{trace_id}` | Get specific forensic trace |
| GET | `/api/forensics/traces` | Forensic connection traces |
| GET | `/api/heatmap/attacks` | Attack connection lines for map |
| GET | `/api/heatmap/clusters` | Geographic threat clusters |
| POST | `/api/heatmap/generate-demo` | Generate demo attack data for the threat map |
| GET | `/api/heatmap/points` | Geographic threat map points |
| GET | `/api/heatmap/summary` | Heatmap summary statistics |
| GET | `/api/heatmap/temporal` | Temporal threat heatmap grid |
| GET | `/api/heatmap/timeline` | Live event timeline |
| GET | `/api/interfaces` | List all network interfaces with status |
| GET | `/api/interfaces/bandwidth` | Get real-time bandwidth per interface |
| GET | `/api/interfaces/primary` | Get the best interface for packet capture |
| POST | `/api/interfaces/test/{interface_name}` | Test capture on a specific interface |
| GET | `/api/isolate/blocked` | List all blocked/isolated IPs |
| POST | `/api/isolate/ip` | Auto-isolate a malicious IP via firewall rules |
| POST | `/api/isolate/quarantine` | Quarantine an endpoint device |
| GET | `/api/lateral-movement/alerts` | Get lateral movement alerts |
| GET | `/api/lateral-movement/hosts` | Get host profiles with lateral movement indicators |
| GET | `/api/lateral-movement/matrix` | Get connection matrix for visualization |
| GET | `/api/lateral-movement/stats` | Get lateral movement detection statistics |
| POST | `/api/network/activity` | Record a network activity event |
| GET | `/api/network/activity/global` | Get global network activity |
| POST | `/api/network/alert/{alert_id}/acknowledge` | Acknowledge a network alert |
| GET | `/api/network/alerts` | Get network alerts |
| GET | `/api/network/blocked-ips` | List blocked IPs |
| GET | `/api/network/classify` | Classify a sample packet |
| POST | `/api/network/demo` | Generate demo network traffic for testing |
| POST | `/api/network/device/add` | Add a device to monitor |
| GET | `/api/network/device/{ip}` | Get specific device details |
| POST | `/api/network/device/{ip}/block` | Block a device |
| POST | `/api/network/device/{ip}/quarantine` | Quarantine a device |
| POST | `/api/network/device/{ip}/unblock` | Unblock a device |
| GET | `/api/network/devices` | Get all discovered devices |
| GET | `/api/network/feed` | Get live packet feed |
| GET | `/api/network/flows` | Active connection flows |
| GET | `/api/network/map` | Get network topology map |
| GET | `/api/network/overview` | Comprehensive network status |
| GET | `/api/network/position` | Detect admin PC position in network topology |
| GET | `/api/network/responses` | Response action history |
| POST | `/api/network/rollback/{event_id}` | Rollback a response action |
| POST | `/api/network/scan/now` | Perform immediate network scan |
| POST | `/api/network/scan/start` | Start continuous network scanning |
| POST | `/api/network/scan/stop` | Stop network scanning |
| POST | `/api/network/start` | Start real-time packet capture |
| GET | `/api/network/stats` | Network monitoring statistics |
| POST | `/api/network/stop` | Stop packet capture |
| GET | `/api/onboarding/status` | Get onboarding wizard status for all steps |
| POST | `/api/onboarding/test-capture` | Run capture test for onboarding wizard |
| GET | `/api/pipeline/blocked` | List blocked IPs |
| POST | `/api/pipeline/e2e-test` | Run end-to-end pipeline test with all layers |
| GET | `/api/pipeline/events` | Recent pipeline events |
| POST | `/api/pipeline/inject` | Inject packets into the pipeline |
| GET | `/api/pipeline/responses` | Response action log |
| GET | `/api/pipeline/stats` | Attack pipeline statistics |
| GET | `/api/pipeline/threats` | Threat summary by type and source |
| POST | `/api/response/block-ip` | Block a specific IP via OS firewall |
| POST | `/api/response/enable-firewall` | Enable real OS firewall execution |
| GET | `/api/response/firewall-audit` | Get OS firewall audit log |
| GET | `/api/response/firewall-status` | Get real OS firewall integration status |
| POST | `/api/response/isolate-ip` | Fully isolate a device from network |
| POST | `/api/response/quarantine-ip` | Quarantine a device via OS firewall |
| POST | `/api/response/unblock-ip` | Remove all firewall blocks for an IP |
| GET | `/api/sensor/config` | Get sensor configuration |
| GET | `/api/sensor/feed` | Get recent sensor packets |
| GET | `/api/sensor/files` | Get detected file transfers |
| GET | `/api/sensor/flows` | Get captured network flows |
| POST | `/api/sensor/process` | Process a packet through the inline sensor |
| GET | `/api/sensor/protocols` | Get protocol distribution |
| POST | `/api/sensor/start` | Start network sensor (suricata/zeek/scapy/demo) |
| GET | `/api/sensor/stats` | Get sensor statistics |
| GET | `/api/sensor/status` | Get sensor status and stats |
| POST | `/api/sensor/stop` | Stop inline network sensor |
| POST | `/api/simulation/run` | Run a simulated attack scenario |
| GET | `/api/simulation/scenarios` | List available attack scenarios |
| GET | `/api/simulator/overview` | Full self-defense overview |
| POST | `/api/simulator/run` | Run a realistic attack campaign |
| GET | `/api/simulator/scenarios` | List available attack scenarios |
| GET | `/api/watchdog/activity` | Get global activity feed |
| POST | `/api/watchdog/alert/{alert_id}/ack` | Acknowledge an alert |
| GET | `/api/watchdog/alerts` | Get watchdog alerts |
| GET | `/api/watchdog/blocked` | Get all blocked IPs |
| GET | `/api/watchdog/device/{ip}` | Get specific device details |
| POST | `/api/watchdog/device/{ip}/block` | Block a device from the network |
| POST | `/api/watchdog/device/{ip}/quarantine` | Quarantine a device |
| POST | `/api/watchdog/device/{ip}/unblock` | Unblock a device |
| GET | `/api/watchdog/devices` | Get all discovered devices |
| GET | `/api/watchdog/flows` | Get top traffic flows (sender -> receiver) |
| GET | `/api/watchdog/map` | Get live network topology map |
| GET | `/api/watchdog/packets` | Get recent captured packets |
| POST | `/api/watchdog/start` | Start the network watchdog |
| GET | `/api/watchdog/stats` | Get watchdog real-time statistics |
| POST | `/api/watchdog/stop` | Stop the network watchdog |
| GET | `/api/watcher/events` | Events from log watchers |
| POST | `/api/watcher/generic` | Watch a generic JSON/CSV log file |
| GET | `/api/watcher/status` | Log watcher status |
| POST | `/api/watcher/stop` | Stop all log watchers |
| POST | `/api/watcher/suricata` | Watch Suricata eve.json in real-time |
| POST | `/api/watcher/zeek` | Watch Zeek log file in real-time |
