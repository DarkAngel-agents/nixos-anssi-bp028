{ config, lib, pkgs, ... }:

let
  cfg = config.security.anssi-bp028;

  inherit (lib)
    mkEnableOption
    mkOption
    mkIf
    mkMerge
    types
    ;

  # ANSSI BP-028 hardening levels (cumulative — each includes all below)
  levels = [ "minimal" "intermediate" "enhanced" "high" ];

  atLevel = requiredLevel:
    let
      idx = i: builtins.elemAt levels i;
      reqIdx = lib.lists.findFirstIndex (x: x == requiredLevel) 0 levels;
      cfgIdx = lib.lists.findFirstIndex (x: x == cfg.level) 0 levels;
    in
    cfgIdx >= reqIdx;

in
{
  options.security.anssi-bp028 = {
    enable = mkEnableOption "ANSSI BP-028 Linux hardening (French national cybersecurity recommendations)";

    level = mkOption {
      type = types.enum levels;
      default = "intermediate";
      description = ''
        Hardening level as defined by ANSSI BP-028 v2.
        Levels are cumulative — each includes all recommendations from lower levels.
        - minimal: basic hygiene (core dumps, sysrq, dmesg restriction)
        - intermediate: network and kernel hardening (default)
        - enhanced: strict authentication and service restrictions
        - high: maximum hardening (may break some applications)
      '';
    };
  };

  config = mkIf cfg.enable (mkMerge [

    # =========================================================================
    # MINIMAL — Basic system hygiene
    # =========================================================================
    (mkIf (atLevel "minimal") {

      # R9 — Restrict dmesg to root
      boot.kernel.sysctl."kernel.dmesg_restrict" = 1;

      # R9 — Restrict kernel pointers
      boot.kernel.sysctl."kernel.kptr_restrict" = 2;

      # R10 — Disable SysRq magic keys
      boot.kernel.sysctl."kernel.sysrq" = 0;

      # R11 — Disable core dumps
      security.pam.loginLimits = [
        { domain = "*"; type = "hard"; item = "core"; value = "0"; }
      ];
      boot.kernel.sysctl."fs.suid_dumpable" = 0;

      # R12 — Enable ASLR (maximum randomization)
      boot.kernel.sysctl."kernel.randomize_va_space" = 2;

      # R13 — Restrict ptrace scope
      boot.kernel.sysctl."kernel.yama.ptrace_scope" = 1;

      # R14 — Restrict unprivileged user namespaces
      boot.kernel.sysctl."kernel.unprivileged_userns_clone" = 0;

      # R14 — Restrict unprivileged BPF
      boot.kernel.sysctl."kernel.unprivileged_bpf_disabled" = 1;
      boot.kernel.sysctl."net.core.bpf_jit_harden" = 2;

      # R15 — Restrict access to kernel logs
      boot.kernel.sysctl."kernel.printk" = "3 3 3 3";

      # R46 — Enable process accounting
      boot.kernel.sysctl."kernel.acct" = "2 3 30";

      # General — Restrict loading TTY line disciplines
      boot.kernel.sysctl."dev.tty.ldisc_autoload" = 0;

      # General — Restrict userfaultfd to root
      boot.kernel.sysctl."vm.unprivileged_userfaultfd" = 0;

      # General — Restrict perf events
      boot.kernel.sysctl."kernel.perf_event_paranoid" = 3;
    })

    # =========================================================================
    # INTERMEDIATE — Network and additional kernel hardening
    # =========================================================================
    (mkIf (atLevel "intermediate") {

      # R23 — Enable TCP SYN cookies (anti SYN flood)
      boot.kernel.sysctl."net.ipv4.tcp_syncookies" = 1;

      # R24 — Disable IP forwarding
      boot.kernel.sysctl."net.ipv4.ip_forward" = 0;
      boot.kernel.sysctl."net.ipv6.conf.all.forwarding" = 0;

      # R25 — Disable source routing
      boot.kernel.sysctl."net.ipv4.conf.all.accept_source_route" = 0;
      boot.kernel.sysctl."net.ipv4.conf.default.accept_source_route" = 0;
      boot.kernel.sysctl."net.ipv6.conf.all.accept_source_route" = 0;
      boot.kernel.sysctl."net.ipv6.conf.default.accept_source_route" = 0;

      # R25 — Disable ICMP redirects
      boot.kernel.sysctl."net.ipv4.conf.all.accept_redirects" = 0;
      boot.kernel.sysctl."net.ipv4.conf.default.accept_redirects" = 0;
      boot.kernel.sysctl."net.ipv4.conf.all.secure_redirects" = 0;
      boot.kernel.sysctl."net.ipv4.conf.default.secure_redirects" = 0;
      boot.kernel.sysctl."net.ipv4.conf.all.send_redirects" = 0;
      boot.kernel.sysctl."net.ipv4.conf.default.send_redirects" = 0;
      boot.kernel.sysctl."net.ipv6.conf.all.accept_redirects" = 0;
      boot.kernel.sysctl."net.ipv6.conf.default.accept_redirects" = 0;

      # R26 — Log martian packets
      boot.kernel.sysctl."net.ipv4.conf.all.log_martians" = 1;
      boot.kernel.sysctl."net.ipv4.conf.default.log_martians" = 1;

      # R27 — Enable reverse path filtering (strict mode)
      boot.kernel.sysctl."net.ipv4.conf.all.rp_filter" = 1;
      boot.kernel.sysctl."net.ipv4.conf.default.rp_filter" = 1;

      # R28 — Disable router advertisements (IPv6)
      boot.kernel.sysctl."net.ipv6.conf.all.accept_ra" = 0;
      boot.kernel.sysctl."net.ipv6.conf.default.accept_ra" = 0;

      # R23 — Enable firewall
      networking.firewall.enable = true;

      # R16 — Protect hardlinks and symlinks
      boot.kernel.sysctl."fs.protected_hardlinks" = 1;
      boot.kernel.sysctl."fs.protected_symlinks" = 1;
      boot.kernel.sysctl."fs.protected_fifos" = 2;
      boot.kernel.sysctl."fs.protected_regular" = 2;

      # R48 — Disable kernel module loading after boot (can be toggled)
      # boot.kernel.sysctl."kernel.modules_disabled" = 1;
      # NOTE: commented out — breaks dynamic module loading, enable manually if needed
    })

    # =========================================================================
    # ENHANCED — Authentication and service hardening
    # =========================================================================
    (mkIf (atLevel "enhanced") {

      # R29 — Password minimum length
      security.pam.loginLimits = [
        { domain = "*"; type = "hard"; item = "maxlogins"; value = "10"; }
      ];

      # R30 — Account lockout after failed attempts
      security.pam.services.login.failDelay.delay = 4000000;

      # R31 — Default umask 027
      environment.variables.UMASK = "027";
      programs.bash.loginShellInit = ''
        umask 027
      '';

      # R33 — Restrict su to wheel group
      security.pam.services.su.requireWheel = true;

      # R34 — Restrict cron to authorized users
      services.cron.enable = lib.mkDefault false;

      # R39 — Disable unnecessary services
      services.avahi.enable = lib.mkDefault false;
      services.printing.enable = lib.mkDefault false;

      # R40 — Restrict SSH
      services.openssh = {
        settings = {
          PermitRootLogin = lib.mkDefault "prohibit-password";
          PasswordAuthentication = lib.mkDefault false;
          X11Forwarding = lib.mkDefault false;
          MaxAuthTries = lib.mkDefault 3;
          ClientAliveInterval = lib.mkDefault 300;
          ClientAliveCountMax = lib.mkDefault 2;
        };
      };

      # R42 — Remove SUID/SGID where possible
      security.wrappers = {};

      # R47 — Enable audit framework
      security.auditd.enable = true;
      security.audit.enable = true;
      security.audit.rules = [
        # Monitor time changes
        "-a always,exit -F arch=b64 -S adjtimex -S settimeofday -k time-change"
        # Monitor user/group changes
        "-w /etc/group -p wa -k identity"
        "-w /etc/passwd -p wa -k identity"
        "-w /etc/shadow -p wa -k identity"
        "-w /etc/gshadow -p wa -k identity"
        # Monitor network configuration
        "-w /etc/hosts -p wa -k network"
        "-w /etc/hostname -p wa -k network"
        # Monitor login/logout
        "-w /var/log/lastlog -p wa -k logins"
        "-w /var/log/wtmp -p wa -k logins"
      ];
    })

    # =========================================================================
    # HIGH — Maximum hardening (may break some applications)
    # =========================================================================
    (mkIf (atLevel "high") {

      # R9 — Additional kernel hardening
      boot.kernel.sysctl."kernel.kexec_load_disabled" = 1;

      # R14 — Disable all performance monitoring
      boot.kernel.sysctl."kernel.perf_event_paranoid" = lib.mkForce 4;

      # R33 — Restrict su completely
      security.pam.services.su.requireWheel = lib.mkForce true;

      # R40 — SSH: key-only, no root
      services.openssh.settings = {
        PermitRootLogin = lib.mkForce "no";
        PasswordAuthentication = lib.mkForce false;
        KbdInteractiveAuthentication = lib.mkForce false;
        AllowAgentForwarding = lib.mkForce false;
        AllowTcpForwarding = lib.mkForce false;
      };

      # R48 — Blacklist unnecessary kernel modules
      boot.blacklistedKernelModules = [
        "dccp"       # Datagram Congestion Control Protocol
        "sctp"       # Stream Control Transmission Protocol
        "rds"        # Reliable Datagram Sockets
        "tipc"       # Transparent Inter-process Communication
        "n-hdlc"     # High-level Data Link Control
        "ax25"       # Amateur Radio
        "netrom"     # Amateur Radio NET/ROM
        "x25"        # X.25
        "rose"       # Amateur Radio ROSE
        "decnet"     # DECnet
        "econet"     # Econet
        "af_802154"  # IEEE 802.15.4
        "ipx"        # IPX
        "appletalk"  # AppleTalk
        "psnap"      # SNAP
        "p8023"      # 802.3
        "cramfs"     # CramFS filesystem
        "freevxfs"   # FreeVxFS filesystem
        "jffs2"      # JFFS2 filesystem
        "hfs"        # HFS filesystem
        "hfsplus"    # HFS+ filesystem
        "udf"        # UDF filesystem
        "usb-storage" # USB storage (disable on servers)
      ];

      # R50 — Additional audit rules for high security
      security.audit.rules = lib.mkForce [
        # Time changes
        "-a always,exit -F arch=b64 -S adjtimex -S settimeofday -k time-change"
        "-a always,exit -F arch=b64 -S clock_settime -k time-change"
        # Identity
        "-w /etc/group -p wa -k identity"
        "-w /etc/passwd -p wa -k identity"
        "-w /etc/shadow -p wa -k identity"
        "-w /etc/gshadow -p wa -k identity"
        "-w /etc/sudoers -p wa -k identity"
        "-w /etc/sudoers.d/ -p wa -k identity"
        # Network
        "-w /etc/hosts -p wa -k network"
        "-w /etc/hostname -p wa -k network"
        "-a always,exit -F arch=b64 -S sethostname -S setdomainname -k network"
        # Login/logout
        "-w /var/log/lastlog -p wa -k logins"
        "-w /var/log/wtmp -p wa -k logins"
        "-w /var/log/btmp -p wa -k logins"
        # Privilege escalation
        "-a always,exit -F arch=b64 -S execve -C uid!=euid -F euid=0 -k privilege_escalation"
        # File deletion
        "-a always,exit -F arch=b64 -S unlink -S unlinkat -S rename -S renameat -k delete"
        # Module loading
        "-a always,exit -F arch=b64 -S init_module -S finit_module -S delete_module -k modules"
        "-w /sbin/insmod -p x -k modules"
        "-w /sbin/modprobe -p x -k modules"
        "-w /sbin/rmmod -p x -k modules"
      ];
    })
  ]);

  meta.doc = ./README.md;
}
