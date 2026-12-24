/* USB tethering (NCM/RNDIS) alongside ap0, plus automatic eBPF TTL fix on any
 * active USB tether interface (ncm*, usb*, rndis*).
 * Copyright (C) 2026 ravindu644 <droidcasts@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later */
#include "internal.h"
#include "mode/mode.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/signalfd.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "cli/cli.h"
#include "core/core.h"
#include "net/ipt/ipt.h"
#include "net/net.h"
#include "virtualap.h"

#define USB_DNSMASQ_CONF VAP_RUN "/usb-dnsmasq.conf"
#define USB_DNSMASQ_PID VAP_RUN "/usb-dnsmasq.pid"
#define USB_DNSMASQ_LEASES VAP_RUN "/usb-dnsmasq.leases"
#define USB_DNSMASQ_LOG VAP_BASE "/logs/usb-dnsmasq.log"
#define USB_MONITOR_PID VAP_RUN "/usb-monitor.pid"
#define USB_IP_FORWARD "/proc/sys/net/ipv4/ip_forward"
#define USB_IDLE_TIMEOUT_MS (5LL * 60 * 1000)
#define SVC_BIN "/system/bin/svc"

static bool is_usb_iface(const char *name) {
  return !strncmp(name, "ncm", 3) || !strncmp(name, "usb", 3) ||
         !strncmp(name, "rndis", 5);
}

static bool iface_oper_up(const char *name) {
  char path[96], buf[16];
  snprintf(path, sizeof(path), "/sys/class/net/%s/flags", name);
  if (read_file(path, buf, sizeof(buf)) <= 0)
    return false;
  unsigned flags = 0;
  return sscanf(buf, "%x", &flags) == 1 && (flags & IFF_UP);
}

bool usb_client_connected(const char *iface) {
  if (!iface || !*iface)
    return false;
  char path[96], buf[16];
  snprintf(path, sizeof(path), "/sys/class/net/%s/carrier", iface);
  return read_file(path, buf, sizeof(buf)) > 0 && buf[0] == '1';
}

/* First USB tether interface present in /sys/class/net, preferring ncm*. */
static bool find_usb_iface(char out[IF_NAMESIZE]) {
  DIR *d = opendir("/sys/class/net");
  if (!d)
    return false;
  char fallback[IF_NAMESIZE] = "";
  struct dirent *e;
  while ((e = readdir(d))) {
    if (!is_usb_iface(e->d_name) || strlen(e->d_name) >= IF_NAMESIZE)
      continue;
    if (!strncmp(e->d_name, "ncm", 3)) {
      snprintf(out, IF_NAMESIZE, "%s", e->d_name);
      closedir(d);
      return true;
    }
    if (!*fallback)
      snprintf(fallback, sizeof(fallback), "%s", e->d_name);
  }
  closedir(d);
  if (*fallback) {
    snprintf(out, IF_NAMESIZE, "%s", fallback);
    return true;
  }
  return false;
}

static void usb_iface_config(struct nl *nl, const struct usb_tether *u) {
  addr_add(nl, u->iface, AF_INET, u->net.gw, 24, false);
  if (!iface_oper_up(u->iface))
    link_set_up(nl, u->iface, true);
  struct route main_rt = {AF_INET,       u->net.net,    u->iface,      u->net.gw,
                          RT_TABLE_MAIN, RTPROT_STATIC, RT_SCOPE_LINK};
  route_replace(nl, &main_rt);
  struct route local_rt = main_rt;
  local_rt.table = ANDROID_LOCAL_NETWORK_TABLE;
  route_replace(nl, &local_rt);
}

static bool wait_usb_ready(char out[IF_NAMESIZE], const char *fn, int max_ms) {
  (void)fn;
  struct timespec ts = {0, 150 * 1000 * 1000};
  for (int waited = 0; waited < max_ms; waited += 150) {
    if (find_usb_iface(out) && iface_oper_up(out)) {
      /* Let Android's Tethering service finish its interface setup. */
      struct timespec settle = {0, 400 * 1000 * 1000};
      nanosleep(&settle, NULL);
      return true;
    }
    nanosleep(&ts, NULL);
  }
  return find_usb_iface(out);
}

struct usb_dns_ctx {
  const char *iface;
  const struct subnet *net;
  const char *dns;
};

static void usb_dns_body(FILE *f, const void *arg) {
  const struct usb_dns_ctx *c = arg;
  /* port=0 disables dnsmasq's DNS listener on ncm0 (avoiding port-53 clashes
   * with Android's dns_tether on fe80::%ncm0) and hands the configured
   * upstream DNS servers directly to USB clients via DHCP option 6. */
  fprintf(f,
          "port=0\ninterface=%s\nbind-interfaces\nexcept-interface=lo\n"
          "listen-address=%s\ndhcp-range=%s,%s,12h\n"
          "dhcp-option=option:router,%s\ndhcp-option=option:dns-server,%s\n"
          "dhcp-leasefile=%s\npid-file=%s\nuser=root\nlog-facility=%s\n"
          "log-dhcp\n",
          c->iface, c->net->gw, c->net->begin, c->net->end, c->net->gw,
          c->dns && *c->dns ? c->dns : DNS_DEFAULT, USB_DNSMASQ_LEASES,
          USB_DNSMASQ_PID, USB_DNSMASQ_LOG);
}

static int usb_dnsmasq_start(const char *iface, const struct subnet *net,
                             const char *dns) {
  pidfile_kill(USB_DNSMASQ_PID, "dnsmasq");
  struct usb_dns_ctx ctx = {iface, net, dns};
  if (write_atomic(USB_DNSMASQ_CONF, 0644, usb_dns_body, &ctx) < 0)
    return -1;
  write_file(USB_DNSMASQ_LOG, "");
  const char *const argv[] = {VAP_BIN "/dnsmasq", "-C", USB_DNSMASQ_CONF, NULL};
  return run_logged(argv, USB_DNSMASQ_LOG) == 0 ? 0 : -1;
}

static void usb_rules_add(struct nl *nl, const struct upstream *up,
                          const struct usb_tether *u) {
  struct rule to = {AF_INET, NULL,          u->net.net,         NULL,
                    NULL,    RT_TABLE_MAIN, PRIO_USB_TO_SUBNET, false};
  rule_add(nl, &to);
  if (up->table > 0) {
    struct rule from = {AF_INET, NULL,      NULL,          u->iface,
                        NULL,    up->table, PRIO_USB_FROM, false};
    rule_add(nl, &from);
  }
}

/* Attach eBPF TTL fix at pref 1 to every active USB tether interface so even
 * Android's native USB tethering (with pref 4 BPF offload) gets TTL 64. */
static void attach_usb_ttl_all(void) {
  DIR *d = opendir("/sys/class/net");
  if (!d)
    return;
  struct dirent *e;
  while ((e = readdir(d))) {
    if (!is_usb_iface(e->d_name) || strlen(e->d_name) >= IF_NAMESIZE)
      continue;
    if (!iface_oper_up(e->d_name))
      continue;
    if (!bpf_ttl_present(e->d_name)) {
      if (bpf_ttl_apply(e->d_name, 65) == 0)
        vap_log("USB TTL fix attached to %s (eBPF).", e->d_name);
    }
  }
  closedir(d);
}

static void clear_usb_ttl_all(void) {
  DIR *d = opendir("/sys/class/net");
  if (!d)
    return;
  struct dirent *e;
  while ((e = readdir(d))) {
    if (!is_usb_iface(e->d_name) || strlen(e->d_name) >= IF_NAMESIZE)
      continue;
    bpf_ttl_clear(e->d_name);
  }
  closedir(d);
}

/* Read iface's first IPv4 address into out. Returns true when found. */
static bool iface_get_ip4(const char *name, char out[INET_ADDRSTRLEN]) {
  struct ifaddrs *ifap = NULL;
  if (getifaddrs(&ifap) < 0)
    return false;
  bool found = false;
  for (struct ifaddrs *p = ifap; p; p = p->ifa_next) {
    if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET ||
        strcmp(p->ifa_name, name))
      continue;
    const struct sockaddr_in *sin = (const struct sockaddr_in *)p->ifa_addr;
    if (inet_ntop(AF_INET, &sin->sin_addr, out, INET_ADDRSTRLEN)) {
      found = true;
      break;
    }
  }
  freeifaddrs(ifap);
  return found;
}

/* True if iface already holds an IPv4 address other than ours (meaning
 * Android's native Tethering service owns DHCP on it). */
static bool iface_has_other_ip4(const char *name, const char *ours) {
  char ip[INET_ADDRSTRLEN];
  return iface_get_ip4(name, ip) && strcmp(ip, ours) != 0;
}

/* Route an Android-tethered USB interface (ncm0/usb0/rndis0) through VirtualAP's
 * normal upstream (v4-wwan2 / VPN) instead of Android's carrier DUN APN. */
static void usb_reroute_apply(struct nl *nl, const struct vap_opts *o,
                              const struct upstream *up,
                              const struct usb_tether *u) {
  bpf_tether_offload_clear(u->iface);
  /* Disable IPv6 on the USB tether iface so clients do not leak IPv6 traffic
   * over Android's carrier DUN IPv6 uplink (wwan4/wwan5). */
  conf6_set(u->iface, "disable_ipv6", "1");
  struct route main_rt = {AF_INET,       u->net.net,    u->iface,      u->net.gw,
                          RT_TABLE_MAIN, RTPROT_STATIC, RT_SCOPE_LINK};
  route_replace(nl, &main_rt);
  struct route local_rt = main_rt;
  local_rt.table = ANDROID_LOCAL_NETWORK_TABLE;
  route_replace(nl, &local_rt);
  usb_rules_add(nl, up, u);
  if (ipt_rules_present(AF_INET, u->iface, u->net.net) == 0) {
    ipt_forward_accept(AF_INET, u->iface, true);
    ipt_masquerade(AF_INET, u->net.net, true);
  }
  if (!strcmp(o->ttl_fix, "1") && !bpf_ttl_present(u->iface))
    bpf_ttl_apply(u->iface, 65);
}

void usb_setup(struct nl *nl, const struct vap_opts *o,
               const struct upstream *up, const struct subnet *ap_net,
               struct usb_tether *u) {
  memset(u, 0, sizeof(*u));
  if (strcmp(o->usb_tether, "1") != 0) {
    if (!strcmp(o->ttl_fix, "1"))
      attach_usb_ttl_all();
    return;
  }

  if (!find_usb_iface(u->iface) || !iface_oper_up(u->iface)) {
    const char *const ncm_argv[] = {SVC_BIN, "usb", "setFunctions", "ncm",
                                    NULL};
    run_quiet(ncm_argv);
    if (!wait_usb_ready(u->iface, "ncm", 3000)) {
      const char *const rndis_argv[] = {SVC_BIN, "usb", "setFunctions", "rndis",
                                        NULL};
      run_quiet(rndis_argv);
      wait_usb_ready(u->iface, "rndis", 2000);
    }
  }
  if (!*u->iface) {
    vap_warn("USB tether requested, but no ncm/usb/rndis interface appeared.");
    return;
  }

  const char *gw = ap_net->third == 43 ? "192.168.44.1" : "192.168.43.1";
  if (!subnet_from_gw(gw, &u->net))
    return;

  if (iface_has_other_ip4(u->iface, u->net.gw)) {
    char cur_ip[INET_ADDRSTRLEN];
    if (iface_get_ip4(u->iface, cur_ip) && subnet_from_gw(cur_ip, &u->net)) {
      u->rerouted = true;
      usb_reroute_apply(nl, o, up, u);
      vap_log("  USB     : %s (%s, bypassing carrier DUN via %s%s)", u->iface,
              u->net.gw, up->table ? up->iface : "pending",
              !strcmp(o->ttl_fix, "1") ? " + eBPF TTL fix" : "");
    } else if (!strcmp(o->ttl_fix, "1") && bpf_ttl_apply(u->iface, 65) == 0) {
      vap_log("  USB     : %s (Android USB tethering active, eBPF TTL fix "
              "attached)",
              u->iface);
    }
    return;
  }

  link_set_up(nl, u->iface, false);
  addr_flush(nl, u->iface, AF_INET, false);
  if (addr_add(nl, u->iface, AF_INET, u->net.gw, 24, false) < 0 ||
      link_set_up(nl, u->iface, true) < 0) {
    vap_warn("USB tether: failed to configure %s (%s).", u->iface, u->net.gw);
    memset(u, 0, sizeof(*u));
    return;
  }

  struct route main_rt = {AF_INET,       u->net.net,    u->iface,      u->net.gw,
                          RT_TABLE_MAIN, RTPROT_STATIC, RT_SCOPE_LINK};
  route_replace(nl, &main_rt);
  struct route local_rt = main_rt;
  local_rt.table = ANDROID_LOCAL_NETWORK_TABLE;
  route_replace(nl, &local_rt);

  usb_rules_add(nl, up, u);
  ipt_forward_accept(AF_INET, u->iface, true);
  ipt_masquerade(AF_INET, u->net.net, true);
  if (usb_dnsmasq_start(u->iface, &u->net, o->dns_servers) < 0)
    vap_warn("USB tether: dnsmasq failed to start on %s.", u->iface);

  if (!strcmp(o->ttl_fix, "1")) {
    if (bpf_ttl_apply(u->iface, 65) < 0)
      vap_warn("USB tether: eBPF TTL fix failed on %s.", u->iface);
  }
  u->managed = true;
  vap_log("  USB     : %s (%s, DHCP + NAT%s)", u->iface, u->net.gw,
          !strcmp(o->ttl_fix, "1") ? " + eBPF TTL fix" : "");
}

void usb_save(const struct usb_tether *u, struct state *st) {
  if ((!u->managed && !u->rerouted) || !*u->iface)
    return;
  state_set(st, "usb_iface", u->iface);
  state_set(st, "usb_gw", u->net.gw);
  state_set(st, "usb_managed", u->managed ? "1" : "0");
}

void usb_teardown(struct nl *nl, const struct state *st) {
  pidfile_kill(USB_DNSMASQ_PID, "dnsmasq");
  unlink(USB_DNSMASQ_CONF);
  clear_usb_ttl_all();

  const char *iface = state_get(st, "usb_iface");
  const char *gw = state_get(st, "usb_gw");
  bool managed = !strcmp(state_get(st, "usb_managed"), "1");
  struct subnet net;
  bool have_net = *gw && subnet_from_gw(gw, &net);

  if (nl) {
    rule_del_prio(nl, AF_INET, PRIO_USB_FROM);
    rule_del_prio(nl, AF_INET, PRIO_USB_TO_SUBNET);
    if (*iface && have_net) {
      struct route rt = {AF_INET, net.net, iface, NULL, RT_TABLE_MAIN, 0, 0};
      route_del(nl, &rt);
      rt.table = ANDROID_LOCAL_NETWORK_TABLE;
      route_del(nl, &rt);
    }
    if (managed && *iface && if_nametoindex(iface)) {
      addr_flush(nl, iface, AF_INET, false);
      link_set_up(nl, iface, false);
    }
  }
  if (have_net)
    ipt_masquerade(AF_INET, net.net, false);
  if (*iface)
    ipt_forward_accept(AF_INET, iface, false);
  if (managed) {
    const char *const reset_argv[] = {SVC_BIN, "usb", "setFunctions", NULL};
    run_quiet(reset_argv);
  }
}

void usb_upstream_update(struct nl *nl, const struct upstream *up,
                         const struct usb_tether *u) {
  if ((!u->managed && !u->rerouted) || !*u->iface)
    return;
  rule_del_prio(nl, AF_INET, PRIO_USB_FROM);
  if (up->table > 0) {
    struct rule from = {AF_INET, NULL,      NULL,          u->iface,
                        NULL,    up->table, PRIO_USB_FROM, false};
    rule_add(nl, &from);
  }
}

void usb_ensure(struct nl *nl, const struct vap_opts *o,
                const struct upstream *up, const struct usb_tether *u) {
  if (u->managed && *u->iface && if_nametoindex(u->iface)) {
    usb_iface_config(nl, u);
    usb_rules_add(nl, up, u);
    if (ipt_rules_present(AF_INET, u->iface, u->net.net) == 0) {
      ipt_forward_accept(AF_INET, u->iface, true);
      ipt_masquerade(AF_INET, u->net.net, true);
    }
  } else if (u->rerouted && *u->iface && if_nametoindex(u->iface)) {
    usb_reroute_apply(nl, o, up, u);
  }
  if (!strcmp(o->ttl_fix, "1"))
    attach_usb_ttl_all();
}

static void usb_monitor_save(const struct upstream *up) {
  struct state st;
  char buf[16];
  if (!state_load(VAP_USB_STATE, &st))
    return;
  snprintf(buf, sizeof(buf), "%d", up->table);
  state_set(&st, "upstream_table", buf);
  state_set(&st, "upstream_iface", up->iface);
  state_save(VAP_USB_STATE, &st);
}

static int usb_monitor_spawn(const struct vap_opts *o,
                             const struct upstream *up,
                             const struct usb_tether *u) {
  int pfd[2];
  if (pipe2(pfd, O_CLOEXEC) < 0)
    return -1;
  pid_t mid = fork();
  if (mid < 0) {
    close(pfd[0]);
    close(pfd[1]);
    return -1;
  }
  if (mid == 0) {
    close(pfd[0]);
    setsid();
    pid_t leaf = fork();
    if (leaf < 0)
      _exit(1);
    if (leaf > 0)
      _exit(0);
    vap_unlock();
    int null = open("/dev/null", O_RDWR);
    if (null >= 0) {
      dup2(null, 0);
      dup2(null, 1);
      dup2(null, 2);
      if (null > 2)
        close(null);
    }
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGTERM);
    sigaddset(&mask, SIGINT);
    sigprocmask(SIG_BLOCK, &mask, NULL);
    int sig = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
    struct nl nl;
    if (sig < 0 || nl_open(&nl) < 0 ||
        pidfile_write(USB_MONITOR_PID, getpid()) < 0)
      _exit(1);
    if (write(pfd[1], "1", 1) < 0)
      _exit(1);
    close(pfd[1]);

    struct upstream cur_up = *up;
    struct usb_tether cur_u = *u;
    long long idle_since = 0;
    for (;;) {
      struct pollfd p = {sig, POLLIN, 0};
      int r = poll(&p, 1, 3000);
      if (r < 0 && errno != EINTR)
        break;
      if (r > 0 && p.revents)
        break;
      if (access(VAP_USB_STATE, F_OK) < 0)
        break;
      struct upstream now;
      if (upstream_resolve(&nl, o->upstream, !strcmp(o->follow_vpn, "1"),
                           &now) == 0 &&
          (now.table != cur_up.table || strcmp(now.iface, cur_up.iface))) {
        vap_log("USB upstream changed: %s (table %d) -> %s (table %d)",
                cur_up.table ? cur_up.iface : "none", cur_up.table, now.iface,
                now.table);
        cur_up = now;
        usb_upstream_update(&nl, &cur_up, &cur_u);
        usb_monitor_save(&cur_up);
      }
      char fwd[8];
      if (read_file(USB_IP_FORWARD, fwd, sizeof(fwd)) > 0 && strcmp(fwd, "1"))
        write_file(USB_IP_FORWARD, "1");
      usb_ensure(&nl, o, &cur_up, &cur_u);
      if (!strcmp(o->auto_off, "1")) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        long long t = ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
        if (usb_client_connected(cur_u.iface)) {
          idle_since = 0;
        } else {
          if (!idle_since)
            idle_since = t;
          if (t - idle_since >= USB_IDLE_TIMEOUT_MS) {
            vap_log("No USB device connected for 5 minutes - stopping USB "
                    "tethering to save battery.");
            if (fork() == 0) {
              execl(VAP_BIN "/virtualap", "virtualap", "usb-stop",
                    (char *)NULL);
              _exit(127);
            }
            break;
          }
        }
      }
    }
    nl_close(&nl);
    unlink(USB_MONITOR_PID);
    _exit(0);
  }
  close(pfd[1]);
  waitpid(mid, NULL, 0);
  char ok;
  ssize_t n = read(pfd[0], &ok, 1);
  close(pfd[0]);
  return n == 1 ? 0 : -1;
}

void usb_only_stop(void) {
  signal(SIGHUP, SIG_IGN);
  pidfile_kill(USB_MONITOR_PID, "virtualap");
  struct state st;
  bool had_state = state_load(VAP_USB_STATE, &st);
  struct nl nl;
  bool have_nl = nl_open(&nl) == 0;
  if (had_state) {
    vap_log("Stopping USB tethering...");
    bool managed = !strcmp(state_get(&st, "usb_managed"), "1");
    usb_teardown(have_nl ? &nl : NULL, &st);
    if (!managed) {
      const char *const reset_argv[] = {SVC_BIN, "usb", "setFunctions", NULL};
      run_quiet(reset_argv);
    }
    if (!strcmp(state_get(&st, "prev_ip_forward"), "0") &&
        access(VAP_STATE, F_OK) < 0)
      write_file(USB_IP_FORWARD, "0");
    unlink(VAP_USB_STATE);
    vap_log("USB tethering stopped.");
  } else {
    clear_usb_ttl_all();
  }
  if (have_nl)
    nl_close(&nl);
}

int usb_only_start(struct vap_opts *o) {
  signal(SIGHUP, SIG_IGN);
  if (access(VAP_USB_STATE, F_OK) == 0)
    usb_only_stop();

  struct nl nl;
  if (nl_open(&nl) < 0) {
    vap_error("Cannot open a netlink socket.");
    return -1;
  }

  struct upstream up;
  upstream_resolve(&nl, o->upstream, !strcmp(o->follow_vpn, "1"), &up);
  if (!dns_any(o->dns_servers))
    snprintf(o->dns_servers, sizeof(o->dns_servers), "%s", DNS_DEFAULT);

  char prev_fwd[8] = "";
  read_file(USB_IP_FORWARD, prev_fwd, sizeof(prev_fwd));
  if (write_file(USB_IP_FORWARD, "1") < 0) {
    vap_error("Failed to enable IP forwarding.");
    nl_close(&nl);
    return -1;
  }

  struct subnet ap_net;
  if (!subnet_from_gw(o->ip_gw, &ap_net))
    subnet_from_gw(GW_DEFAULT, &ap_net);

  struct vap_opts uo = *o;
  snprintf(uo.usb_tether, sizeof(uo.usb_tether), "1");

  vap_log("Starting USB-only tethering (no Wi-Fi hotspot)...");
  struct usb_tether u;
  usb_setup(&nl, &uo, &up, &ap_net, &u);
  nl_close(&nl);

  if (!*u.iface) {
    if (!strcmp(prev_fwd, "0") && access(VAP_STATE, F_OK) < 0)
      write_file(USB_IP_FORWARD, "0");
    vap_error("USB tethering failed: no USB network interface found.");
    return -1;
  }

  struct state st = {0};
  char buf[32];
  state_set(&st, "usb_iface", u.iface);
  if (u.managed || u.rerouted)
    state_set(&st, "usb_gw", u.net.gw);
  state_set(&st, "usb_managed", u.managed ? "1" : "0");
  state_set(&st, "upstream", uo.upstream);
  snprintf(buf, sizeof(buf), "%d", up.table);
  state_set(&st, "upstream_table", buf);
  state_set(&st, "upstream_iface", up.iface);
  state_set(&st, "prev_ip_forward", prev_fwd);
  log_stamp(buf);
  state_set(&st, "started", buf);
  state_save(VAP_USB_STATE, &st);

  if (usb_monitor_spawn(&uo, &up, &u) < 0)
    vap_warn("USB monitor could not start; upstream switches will not update.");

  vap_log("USB tethering is ACTIVE!");
  if (up.table)
    vap_log("  Upstream: %s (table %d)", up.iface, up.table);
  else
    vap_log("  Upstream: none yet");
  return 0;
}

bool usb_status(char iface[IF_NAMESIZE], char gw[16], bool *ttl) {
  iface[0] = '\0';
  gw[0] = '\0';
  *ttl = false;

  struct state st;
  bool have = state_load(VAP_USB_STATE, &st);
  if (!have)
    have = state_load(VAP_STATE, &st);
  if (!have)
    return false;

  const char *ifn = state_get(&st, "usb_iface");
  if (!*ifn || !if_nametoindex(ifn) || !iface_oper_up(ifn))
    return false;
  snprintf(iface, IF_NAMESIZE, "%s", ifn);
  const char *ugw = state_get(&st, "usb_gw");
  if (*ugw)
    snprintf(gw, 16, "%s", ugw);
  *ttl = bpf_ttl_present(iface);
  return true;
}
