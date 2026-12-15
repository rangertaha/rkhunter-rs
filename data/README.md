# Data sources

The data rkhunter-rs checks against was written for this project and is MIT
licensed like the code. It uses public, factual information only: artifact
paths and module names from published malware research and the malware
authors' own repositories, the kernel's documentation and the OpenSSH and
sudo manuals. No code, signature database or test list was taken from
rkhunter, chkrootkit, unhide or lynis (all GPL).

## Rootkit artifacts (rootkits.toml)

Each entry names the files, directories, library file names and kernel
module names the source documents. Only names specific to the malware are
listed; generic paths a normal system could have are left out. Library file
names (`names`) are looked up in /lib, /lib64, /usr/lib, /usr/lib64 and their
tls and multiarch directories.

| Entry | Artifacts | Source | Checked |
|---|---|---|---|
| Diamorphine | module `diamorphine` | https://github.com/m0nad/Diamorphine | 2026-12-15 |
| Reptile | /reptile and its reptile, reptile_cmd, reptile_shell, reptile_start, reptile_rc; /lib/udev/reptile; modules `reptile`, `reptile_module` | https://github.com/f0rb1dd3n/Reptile | 2026-12-15 |
| Reptile (variant) | /etc/intel_audio with intel_audio_start and intel_audio_reverse; module `intel_audio` | https://asec.ahnlab.com/en/55785/ | 2026-12-15 |
| Suterusu | module `suterusu` | https://github.com/mncoppola/suterusu | 2026-12-15 |
| KoviD | module `kovid` | https://github.com/carloslack/KoviD | 2026-12-15 |
| Nuk3Gh0st | /usr/share/nuk3gh0st, /etc/init.d/nuk3gh0st.startup, /etc/init/nuk3gh0st.conf; module `rootkit` | https://github.com/juanschallibaum/Nuk3Gh0st | 2026-12-15 |
| brokepkg | module `brokepkg` | https://github.com/R3tr074/brokepkg | 2026-12-15 |
| Syslogk | /etc/rc-Zobk0jpi, /etc/rc-Zobk0jpi/PgSD93ql, /proc/syslogk | https://www.gendigital.com/blog/insights/research/linux-threat-hunting-syslogk-a-kernel-rootkit-found-under-development-in-the-wild | 2026-12-15 |
| Jynx2 | /XxJynx, /XxJynx/reality.so | https://github.com/chokepoint/Jynx2 | 2026-12-15 |
| OrBit | /lib/libntpVnQE6mk with .l, .logpam and sshpass.txt; /dev/shm/ldx/.l; /tmp/.orbit | https://intezer.com/blog/incident-response/orbit-new-undetected-linux-threat/ | 2026-12-15 |
| Ebury | libkeyutils.so.1.9, libns2.so, libns5.so, libpw3.so, libpw5.so, libsbr.so, libslr.so, libstz.so, libtsq.so, libtsr.so, libkeystats.so, libkeyctl.so, librwctl.so | https://github.com/eset/malware-ioc/tree/master/windigo and https://web-assets.esetstatic.com/wls/2014/03/operation_windigo.pdf | 2026-12-15 |
| XorDdos | /etc/cron.hourly/gcc.sh, /etc/cron.hourly/gcc4.sh, /var/run/gcc.pid, /proc/rs_dev, /lib/libudev.so.6 | https://www.microsoft.com/en-us/security/blog/2022/05/19/rise-in-xorddos-a-deeper-look-at-the-stealthy-ddos-malware-targeting-linux-devices/ | 2026-12-15 |
| Kinsing | /etc/kinsing, /tmp/kinsing, /var/tmp/kinsing, /dev/shm/kinsing, /etc/libsystem.so, /lib/systemd/system/bot.service | https://www.trendmicro.com/en_us/research/20/k/analysis-of-kinsing-malwares-use-of-rootkit.html | 2026-12-15 |
| Kinsing | /tmp/kdevtmpfsi | https://www.sysdig.com/blog/zoom-into-kinsing-kdevtmpfsi | 2026-12-15 |
| BPFDoor | /dev/shm/kdmtmpflush, /var/run/haldrund.pid, /var/run/kdevrund.pid | https://www.elastic.co/security-labs/a-peek-behind-the-bpfdoor | 2026-12-15 |
| perfctl | /usr/bin/perfcc, /usr/bin/wizlmsh, /usr/lib/libpprocps.so, /usr/lib/libfsnkdev.so, /root/.config/cron/perfcc, /tmp/.xdiag | https://www.aquasec.com/blog/perfctl-a-stealthy-malware-targeting-millions-of-linux-servers/ | 2026-12-15 |
| Phalanx2 | /etc/khubd.p2 | https://isc.sans.edu/diary/Active+attacks+using+stolen+SSH+keys+UPDATED/4937/ | 2026-12-15 |

To add an entry, put it in rootkits.toml with its `source`, add a row here,
and keep to names the source states. A path that a legitimate package could
also own does not belong in the list.

## Other data in the code

* The critical tools and config files recorded by `baseline`
  (`src/baseline.rs`) are the standard shell, file, process, network,
  account, module and package tools of Linux distributions and the files
  that control logins, sudo, PAM, the loader and startup.
* The kernel taint letters (`kernel-taint`) follow the kernel's
  Documentation/admin-guide/tainted-kernels.rst.
* The kernel parameters and the values asked for (`sysctl-*`) follow the
  kernel's Documentation/admin-guide/sysctl/ (kernel.rst, fs.rst, net.rst)
  and Documentation/networking/ip-sysctl.rst.
* The sshd keywords and their defaults (`ssh-*`) follow sshd_config(5) of
  OpenSSH 9.x; the sudoers syntax (`sudo-*`) follows sudoers(5).
* The startup file locations follow crontab(5), systemd.unit(5) and the
  distributions' rc and profile conventions.

## Test fixtures

The images built by `tests/common/mod.rs` (and `cargo run --example
fixture`) were written for the tests. Their planted rootkit files are empty
or hold a line of text: they only carry the names from rootkits.toml.
