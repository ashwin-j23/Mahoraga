# What Mahoraga does against every attack on your list

**Legend**
🛡️ stopped automatically · 👁️ detected and you're alerted · ⚙️ checked by `mahoraga audit` or fixed by `harden.sh` ·
⚠️ partly covered · ❌ no software on the device can stop it (what to do instead is written next to it)

**How it handles anything it hasn't seen before** (zero-days, new variants, polymorphic code): it judges
**behaviour**, not just signatures. That means the attack rules, the AI model that learns what's normal on
your machine, ransomware decoy files, privilege-escalation and injection checks, file entropy and
obfuscation checks, and fresh malware hashes downloaded twice a day. When it catches something new, the
**malware lab** studies it in a sandbox and writes a new signature, so the next copy or variant is caught
instantly. Nothing can promise to catch 100% of brand-new targeted attacks. Layers + updates + backups are
what work in practice.

---

## 1. Computer virus types
| Attack | Mahoraga |
|---|---|
| Boot sector virus, Bootkit | 👁️ boot sector (MBR/GPT) hash watched, EFI/boot files watched · ⚙️ Secure Boot check |
| File infector, Overwrite, Cavity, Sparse infector, Companion, Direct action, Resident | 🛡️ ClamAV / Defender signatures + fresh MalwareBazaar hashes + learned signatures on every new/changed file in watched folders and the nightly scan. ⚠️ a virus patching *system* programs is also caught by package checks (`pacman -Qkk`, `sfc /scannow`) |
| Macro virus | 🛡️ Office files: macros + auto-run + shell/download calls → quarantine; Office app launching cmd/PowerShell is killed |
| Multipartite | 🛡️ each part (file, boot sector, persistence) is covered by its own layer |
| Polymorphic, Metamorphic, Encrypted, Armored virus | 🛡️/👁️ packed/encrypted-code check (entropy, UPX), obfuscation check, behaviour rules, AI anomalies, learned *string* signatures that survive re-packing |
| Stealth virus | 👁️ hides from the OS: catches the *signs* (LD_PRELOAD, memfd, ptrace, deleted binaries, integrity changes). ❌ a kernel rootkit that's already in can lie to any program. Reinstall if one is ever suspected |
| Script virus | 🛡️ script heuristics (PowerShell, VBS/JS, bash, Python, PHP) + command-line rules |
| Network virus / worm | 🛡️ see Worm below |

## 2. Malware types
| Attack | Mahoraga |
|---|---|
| Trojan horse, Dropper, Downloader | 🛡️ file scanning, double-extension/disguise checks, cracked-software/keygen check, "download → chmod → run" rule, browser/Office/script-host child rules. The AI brain kills the dropper's whole process tree and wipes what it dropped |
| RAT, Backdoor | 🛡️ reverse/bind-shell detection, new listening ports, C2 blocklists, learned C2 addresses (blocked in and out) |
| Worm | 🛡️ fan-out detection (talking to hundreds of hosts), SSH/RDP brute-force bans, SMBv1 check ⚙️, USB-worm checks (autorun.inf, shortcut tricks) |
| Ransomware | 🛡️ decoy files (kills the encrypting process), backup-deletion commands blocked, ransomware family markers, **automatic network isolation**. ❌ keep offline backups. They're the real cure |
| Spyware, Keylogger, Screenlogger, Stalkerware | 👁️ lab tags these capabilities in captured samples. Injection/ptrace/LD_PRELOAD/DLL checks, new-keyboard (BadUSB) alerts, Accessibility/notification-reading APKs flagged |
| Password stealer, Information stealer, Banking trojan | 🛡️ browser-password/cookie theft patterns, Keychain reading, fake macOS password prompts, LSASS dumping (Sysmon), Mimikatz/LaZagne, banking-trojan APK permission combos, Feodo C2 blocklist (Emotet/QakBot/Dridex/TrickBot) |
| Rootkit | 👁️ `/etc/ld.so.preload`, kernel module loading from temp, new SUID programs, hidden processes via memfd, integrity of system files |
| Bot, Botnet | 🛡️ botnet C2 blocklists in and out, DDoS-bot capability tagging, fan-out detection, Mirai/Gafgyt markers |
| Wiper | 🛡️ `dd`/`cipher /w`/`shred` on disks killed, decoys, boot-sector watch |
| Cryptojacker | 🛡️ miner names, stratum pools, `--donate-level`, sustained-CPU from unknown programs, mining-pool ports |
| Fileless malware | 🛡️ memfd programs, PowerShell download-and-run, AMSI bypass, encoded commands, WMI persistence, LOLBin abuse |
| Logic bomb | ⚠️ caught when it fires (behaviour), or earlier if its code matches signatures |
| Scareware, Rogue security software | ⚠️ signatures + cracked-software check. Don't install "PC cleaners" from pop-ups |
| Browser hijacker | 👁️ proxy / PAC changes, new root certificates, hosts file, macOS profiles. ⚠️ extensions are not scanned yet |
| Mobile malware | 🛡️ Android: APK analysis (permissions, hidden code, chat-app delivery) |
| Firmware malware | ⚠️ Secure Boot check + boot files watched. ❌ firmware can't be read reliably from the OS. Keep BIOS/UEFI updated |
| Webshell | 🛡️ PHP/JSP/ASPX webshell patterns in files + webshell requests in web logs → IP blocked |
| Exploit kit | 🛡️ browser-launched-shell rule, HTML smuggling, malicious PDFs, Office exploits (Follina, Equation Editor, remote templates) |
| Supply chain malware | 🛡️ OSV check of installed pip/npm packages against known-malicious (MAL-) entries, daily |

## 3. Famous malware
Brain, Michelangelo, Jerusalem, CIH, Melissa, ILOVEYOU, Mydoom, Sobig, SQL Slammer, Conficker, Morris, Code Red,
Nimda, Stuxnet, Flame, Duqu, Zeus, Emotet, TrickBot, Dridex, QakBot, Agent Tesla, DarkComet, njRAT, BlackEnergy,
Mirai, Gh0st RAT, WannaCry, NotPetya, Petya, LockBit, Ryuk, REvil, CryptoLocker, CryptoWall, Maze, Conti,
BlackCat, Clop, DarkSide, HermeticWiper, WhisperGate, FinFisher, XLoader, RedLine, Raccoon, FormBook, Remcos,
BazarLoader:
🛡️ all have ClamAV/Defender signatures. Fresh samples come from MalwareBazaar twice a day. The
Emotet/TrickBot/Dridex/QakBot/BazarLoader command servers are on the Feodo blocklist. The lab names many of
these families when it studies a capture. Their *techniques* (macro droppers, SMB worms, LSASS dumping,
backup deletion, wipers) are covered by the behaviour rules above even when a signature is missing.
**Pegasus / Predator** (phone spyware with zero-click exploits): ❌ no app can detect these. Keep the
phone updated and turn on iPhone Lockdown Mode if you're at risk.

## 4. Network attacks
| Attack | Mahoraga |
|---|---|
| DoS, DDoS, SYN flood, UDP flood, ICMP flood | 👁️🛡️ SYN-flood detection + source bans, firewall-drop floods banned, HTTP floods banned, ⚙️ syncookies. ❌ a big DDoS fills your internet line before it reaches you. Use your ISP or Cloudflare |
| DNS amplification | ⚙️ don't run an open DNS resolver (firewall) · 🛡️ floods banned |
| DNS spoofing, DNS cache poisoning, DNS hijacking, Pharming | 👁️ well-known sites resolving to private IPs, DNS-server changes, hosts file, macOS /etc/resolver |
| ARP spoofing, Man-in-the-middle | 👁️ router MAC change, one MAC claiming the router + another IP |
| DHCP spoofing / rogue DHCP | 👁️ gateway/DNS change on the same Wi-Fi |
| IP spoofing | ⚙️ reverse-path filtering (harden.sh) |
| MAC spoofing | ⚠️ seen indirectly through ARP checks |
| Man-in-the-browser, Session hijacking | 🛡️ browser-injection malware caught by injection/DLL checks. 👁️ new root certificates and proxies |
| TCP reset attack | ⚙️ `tcp_rfc1337`. ❌ otherwise needs encrypted protocols (TLS/VPN) |
| Replay attack, Packet sniffing, Network eavesdropping | 👁️ open Wi-Fi warning. ❌ use HTTPS/VPN everywhere |
| Evil twin, Rogue access point | 👁️ same Wi-Fi name with weaker security, new access point from a different manufacturer |
| Wi-Fi deauthentication | ❌ happens in the air before your OS sees anything. Use WPA3 (protected management frames) |
| Routing attack, BGP hijacking, VLAN hopping | ❌ internet/ISP or switch-level. Not visible from a PC (Spamhaus DROP blocks hijacked ranges) |
| Port scanning (recon) | 🛡️ firewall drop logs → scanner banned |

## 5. Web application attacks (your home server)
The web guard reads nginx/Apache/Caddy/IIS logs, scores every request, and blocks the attacker's IP.
| Attack | Mahoraga |
|---|---|
| SQL injection (blind, union-based), NoSQL injection, LDAP injection, XML injection, XXE | 🛡️ detected in requests → IP blocked |
| XSS (reflected, stored, DOM-based) | 🛡️ reflected/stored payloads in requests. ⚠️ DOM-based never reaches the server. Fix in your code |
| Command / OS command injection, Server-side template injection, Deserialization | 🛡️ detected → IP blocked |
| SSRF | 🛡️ cloud-metadata/localhost URLs in parameters |
| LFI, RFI, Directory / path traversal | 🛡️ detected → IP blocked |
| HTTP request smuggling, Response splitting, Host header injection | ⚠️ response splitting detected. Smuggling/host headers aren't in standard logs. Keep nginx/Apache updated |
| Webshell / File upload vulnerability | 🛡️ requests to scripts in upload folders, webshell commands, webshell files on disk |
| Log4Shell, Shellshock | 🛡️ instant block |
| CSRF, Clickjacking, IDOR, Broken access control, Authentication bypass, Open redirect | ❌ logic bugs in your app that don't look like attacks in logs. Fix in code (CSRF tokens, `X-Frame-Options`, access checks) |
| Scanners (sqlmap, nikto, nuclei...) and secret probing (`/.env`, `/.git`) | 🛡️ blocked |

## 6. Password & authentication attacks
| Attack | Mahoraga |
|---|---|
| Brute force, Dictionary attack, Default passwords | 🛡️ SSH/RDP/SMB/web login bans (doubling up to 7 days). ⚙️ password-login and empty-password checks |
| Password spraying, Credential stuffing | 👁️ many IPs × few tries detected (SSH, Windows, web) |
| Pass-the-hash, Pass-the-ticket, Golden/Silver ticket, Kerberoasting, AS-REP roasting | 🛡️ Mimikatz/Rubeus command lines killed. 👁️ Windows events 4624-type-9, 4769-RC4, 4768-no-preauth |
| Credential dumping, Offline cracking, Rainbow tables | 🛡️ LSASS dumping (Sysmon), SAM/NTDS copying, LaZagne, hashcat/john. ⚙️ LSA protection, WDigest |
| Credential harvesting, Session token theft | 🛡️ stealer patterns, phishing pages, browser-cookie theft |
| MFA fatigue, OTP interception, Authentication replay | ⚠️ OTP-stealing Android apps flagged. ❌ MFA fatigue is social. Use number-matching MFA / passkeys |

## 7. Social engineering
| Attack | Mahoraga |
|---|---|
| Phishing, Spear phishing, Whaling, Clone phishing, BEC, CEO fraud, Email spoofing | ⚠️ the attachments are caught (Office macros, LNK, ISO, HTML smuggling, phishing HTML/SVG, password-protected zips, double extensions). ❌ Mahoraga can't read your email. Check sender addresses, call to confirm money requests |
| Smishing, Vishing, Quishing, Pretexting, Impersonation, Tech-support scam, Fake job offers | ❌ these trick a person, not a computer. Mahoraga catches the malware or remote-access tools they try to install afterwards |
| Baiting (infected USB) | 🛡️ every new USB drive is scanned automatically |
| Watering hole | 🛡️ browser-exploit rules + C2 blocklists |
| Tailgating, Shoulder surfing | ❌ physical. Lock your screen |
| Scareware | see Malware types |

## 8. Operating-system attacks
| Attack | Mahoraga |
|---|---|
| Privilege escalation (local, remote), Kernel exploitation | 🛡️ root process appearing under a normal user (killed), effective-root without setuid, new SUID files, SUID in temp. ⚙️ ASLR, updates |
| DLL hijacking, DLL side-loading, DLL injection, Process injection | 🛡️ DLLs / .so / dylibs loaded from temp/Downloads (scanned, malicious ones killed), LD_PRELOAD/DYLD_INSERT, ptrace, Sysmon CreateRemoteThread |
| Process hollowing | 🛡️ Sysmon ProcessTampering (Windows) |
| Rootkit / Bootkit installation, UEFI/BIOS attack | 👁️ see Rootkit/Bootkit. ⚙️ Secure Boot |
| Registry manipulation, Persistence, Scheduled-task abuse, Service abuse | 🛡️ Run keys, services, IFEO, AppInit, LSA, WMI, Defender exclusions, tasks, cron, systemd, LaunchAgents. **The AI removes persistence that launches malware** |
| Living off the land | 🛡️ certutil, bitsadmin, mshta, regsvr32, rundll32, wmic, msiexec, PowerShell rules |
| Container escape, Sandbox escape | 👁️ nsenter/privileged/host-mount commands. ❌ a true escape exploit is a kernel bug. Keep the kernel updated |

## 9. Wireless & Bluetooth
| Attack | Mahoraga |
|---|---|
| Evil twin, Rogue AP | 👁️ see Network attacks |
| Wi-Fi password cracking, WPS PIN, KRACK, Deauth | ❌ attacks your router over the air. Use WPA3 or WPA2-AES, turn WPS off, update router firmware |
| Bluejacking, Bluesnarfing, Bluebugging, Bluetooth spoofing | 👁️ new Bluetooth pairings. Turn Bluetooth off when unused |
| RFID cloning, NFC relay | ❌ card/phone hardware level |
| Wireless eavesdropping | 👁️ open-Wi-Fi warning. Use a VPN |

## 10. Cloud & infrastructure
| Attack | Mahoraga |
|---|---|
| SSRF, API abuse | 🛡️ web guard (your server) |
| Container escape | 👁️ see OS attacks |
| Secret leakage | 🛡️ probes for `.env`/`.git`/keys blocked. ⚠️ secrets already pushed to GitHub need rotating |
| CI/CD compromise, Supply chain, Dependency confusion, Typosquatting | 🛡️ installed pip/npm packages checked against OSV malicious-package list daily |
| Cloud cryptojacking | 🛡️ miners on your machines/servers |
| DNS hijacking | 👁️ DNS checks. Domain takeover is ❌ (your domain registrar → turn on registrar lock + 2FA) |
| Backup destruction | 🛡️ shadow-copy/backup deletion commands killed |
| Cloud account hijacking, Misconfiguration, Exposed buckets, Kubernetes abuse, Hypervisor escape | ❌ these live in your cloud account, not on your PC. Use 2FA on cloud accounts and the provider's own security tools (AWS Security Hub, GuardDuty) |

## 11. Mobile & Android
| Attack | Mahoraga |
|---|---|
| Android trojan, Banking malware, SMS trojan, Overlay attack, Fake apps, Malicious APKs, Accessibility abuse, Mobile spyware, Mobile RAT | 🛡️ APK analysis on arrival (Downloads, WhatsApp, Telegram, Bluetooth): permission combos, hidden code loaders, chat-app delivery |
| Mobile ransomware | 🛡️ decoys in Documents/Pictures/DCIM (alert) |
| SIM swapping, SIM cloning | ❌ happens at your mobile carrier. Set a SIM PIN / port-out lock with your carrier |
| Juice jacking | ❌ use your own charger or a data-blocker cable |
| QR-code scams, Mobile session hijacking | ❌ check the URL before you log in |

## 12. Cryptographic attacks
| Attack | Mahoraga |
|---|---|
| SSL stripping, Certificate spoofing, Downgrade | 👁️ new trusted root certificates (Linux/Windows/macOS), proxy/PAC changes, open Wi-Fi |
| Weak keys | ⚙️ SSH config audit |
| Cold boot | ⚙️ disk-encryption check (FileVault/BitLocker/LUKS) |
| Birthday, Collision, Padding oracle, Timing, Side-channel, Quantum | ❌ flaws in crypto code/hardware. Keep OS, browser and OpenSSL updated |

## 13. Hardware & physical
| Attack | Mahoraga |
|---|---|
| BadUSB, USB drop | 🛡️ new-keyboard alert + automatic scan of every USB drive |
| Evil maid, Physical tampering | 👁️ boot sector/EFI/boot files watched. ⚙️ Secure Boot + disk encryption checks |
| DMA attack | ⚙️ Windows memory integrity (VBS) noted. Turn on Kernel DMA Protection / IOMMU |
| Hardware trojans, Firmware/BIOS implants, Hardware keyloggers, Rowhammer, Hardware supply chain | ❌ below the OS. Buy from trusted sellers, update firmware, look for inline USB devices |

## 14. Advanced attacks
| Attack | Mahoraga |
|---|---|
| APT, Multi-stage attack, Lateral movement, C2, Data exfiltration, Defense evasion, Persistence | 🛡️ these are many small steps, which is what the **AI brain** is for: it adds up evidence from every layer per program and per IP, and acts when the total is high enough. PsExec/WMI/WinRM lateral movement, bulk uploads (rclone/mega), log wiping, Defender tampering, C2 blocklists |
| Zero-day, N-day | ⚠️ zero-day: behaviour layers + lab learning. N-day: ⚙️ update checks (pacman/Windows Update/vulnerable packages) |
| Insider threat | 👁️ new accounts, admin-group changes, SSH keys, logins from outside your network |
| Destructive attack | 🛡️ wipers, ransomware, isolation |

## 15. Famous campaigns
| Campaign | Mahoraga |
|---|---|
| WannaCry, NotPetya, EternalBlue | ⚙️ SMBv1 check · 🛡️ signatures, backup-deletion and ransomware rules, worm bans |
| Log4Shell, Shellshock, Heartbleed | 🛡️ Log4Shell/Shellshock web blocks. Heartbleed: ⚙️ keep OpenSSL updated (vulnerable-package audit) |
| Mirai botnet / Dyn DNS attack | 🛡️ Mirai markers, telnet/SSH brute-force bans. ⚙️ no default passwords |
| SolarWinds, Kaseya, Codecov, MOVEit, Hafnium | ⚠️ supply-chain/server-software attacks: their *post-exploitation* (webshells, LSASS dumping, C2) is caught. ❌ the original bug must be patched by the vendor |
| Stuxnet, Operation Aurora, Shady RAT, Cloud Hopper, Colonial Pipeline, Target, Equifax | ⚠️ techniques covered (USB, zero-days → behaviour, RATs, ransomware, webshells). These targeted big organisations with whole security teams |

---

## 16. Spy devices
| Spy device | Mahoraga |
|---|---|
| Hidden Wi-Fi cameras (hotel/rental/office), IP cameras, DVRs | 🛡️ network sweep + recognition (RTSP stream, ONVIF/Dahua/XMEye services, camera brands, spy-cam chip makers, UPnP names) → alert, block from this computer (`mahoraga spy block`, or automatic with `auto_block_cameras`) |
| New/unknown devices joining your network | 👁️ every new device reported with maker and open services |
| AirTag / Tile / SmartTag following you | 👁️ laptops scan Bluetooth and alert when the same tracker stays with you 30+ min across places |
| Spyware / RAT / stalkerware using your camera or microphone | 🛡️ unknown programs reported, hidden ones killed (Linux, Windows). macOS: watch for the green/orange dot |
| BadUSB / Rubber Ducky / O.MG-style cables, Digispark/Teensy boards | 🛡️ switched off at OS level (Linux/Windows) + new-keyboard alert |
| Rogue USB network adapters (LAN Turtle, PoisonTap) | 🛡️ alert; keyboard combos switched off |
| Stalkerware apps on Android | 👁️ installed-app check against known stalkerware names (with safety advice) |
| ARP-spoofing "spy" box on your network | 👁️ see Network attacks |
| SD-card-only cameras, GPS trackers with a SIM, inline hardware keyloggers, audio bugs | ❌ they never talk to your devices. Check physically (flashlight for lens glints, check the cable between keyboard and computer, look under the car) |

### The automatic response, step by step
1. **Detect**: one of the layers above fires.
2. **Think**: the AI brain adds up all evidence for that program/IP in the last 30 min. A single critical sign or
   enough smaller signs (score 12) = act. A core OS process is never killed (you get told instead).
3. **Stop**: kill the program and every child, and walk up to the dropper that started it.
4. **Close the way in**: wipe what it dropped nearby, remove autostart entries that launch it (cron lines,
   systemd units, LaunchAgents, Run keys, services, scheduled tasks), block every address it talked to (in and out).
5. **Contain**: on ransomware, cut the machine off the internet (your home network stays reachable)
   for 60 min. `mahoraga isolate off` to undo.
6. **Vault**: the sample is scrambled (can't run), the original is overwritten and deleted.
7. **Study**: the lab analyses it in a sandbox with no network (bubblewrap/unshare on Linux, sandbox-exec on
   macOS) and never runs it. Report: what it does, which family, which servers it contacts.
8. **Learn**: exact hash + a string signature (tested against clean system programs so it never flags
   normal software) + attacker addresses go into Mahoraga's own protection. Then it hunts for other copies.
9. **Destroy**: after 14 days (or right away, with `keep_samples_days: 0`) the sample is wiped for good.
   The protection it produced stays.
