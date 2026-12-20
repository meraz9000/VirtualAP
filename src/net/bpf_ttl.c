/* eBPF tc cls_bpf fallback for the TTL fix on kernels without xt_HL (stock
 * Android GKI). Attached on ap0 ingress, rewriting IPv4 TTL and IPv6 Hop Limit
 * to 64 + hops so forwarded packets leave the phone with 64.
 * Copyright (C) 2026 ravindu644 <droidcasts@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later */
#include "internal.h"
#include "net/net.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/pkt_cls.h>
#include <linux/pkt_sched.h>
#include <net/if.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "core/core.h"

#ifndef TC_H_CLSACT
#define TC_H_CLSACT TC_H_INGRESS
#endif
#ifndef TC_H_MIN_INGRESS
#define TC_H_MIN_INGRESS 0xfff2u
#endif
#ifndef TCA_BPF_FLAG_ACT_DIRECT
#define TCA_BPF_FLAG_ACT_DIRECT (1u << 0)
#endif

#define BPF_TTL_PRIO 1u
#define BPF_TTL_HANDLE 1u
#define BPF_TTL_NAME "vap_ttl"

#define INS(c, d, s, o, i)                                                     \
  ((struct bpf_insn){.code = (uint8_t)(c),                                     \
                     .dst_reg = (uint8_t)(d),                                  \
                     .src_reg = (uint8_t)(s),                                  \
                     .off = (int16_t)(o),                                      \
                     .imm = (int32_t)(i)})

#define MOV64_REG(d, s) INS(BPF_ALU64 | BPF_MOV | BPF_X, d, s, 0, 0)
#define MOV64_IMM(d, i) INS(BPF_ALU64 | BPF_MOV | BPF_K, d, 0, 0, i)
#define ADD64_IMM(d, i) INS(BPF_ALU64 | BPF_ADD | BPF_K, d, 0, 0, i)
#define LDX_MEM(sz, d, s, o) INS(BPF_LDX | (sz) | BPF_MEM, d, s, o, 0)
#define ST_MEM(sz, d, o, i) INS(BPF_ST | (sz) | BPF_MEM, d, 0, o, i)
#define JMP_IMM(op, d, i, o) INS(BPF_JMP | (op) | BPF_K, d, 0, o, i)
#define JMP_A(o) INS(BPF_JMP | BPF_JA, 0, 0, o, 0)
#define CALL(fn) INS(BPF_JMP | BPF_CALL, 0, 0, 0, fn)
#define EXIT_INS() INS(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)

struct prog {
  struct bpf_insn insns[80];
  size_t n;
  size_t exits[24];
  size_t nexits;
};

static void emit(struct prog *p, struct bpf_insn ins) {
  if (p->n < sizeof(p->insns) / sizeof(p->insns[0]))
    p->insns[p->n++] = ins;
}

static void emit_out(struct prog *p, struct bpf_insn jmp) {
  if (p->nexits < sizeof(p->exits) / sizeof(p->exits[0]))
    p->exits[p->nexits++] = p->n;
  emit(p, jmp);
}

/* Rewrites IPv4 TTL and IPv6 Hop Limit to target on ap0 ingress. Skips
 * ttl/hl <= 1 (traceroute and link-local), IPv6 hl == 255 (NDP requires 255),
 * and multicast/broadcast/link-local destinations. */
static size_t build_prog(struct bpf_insn out[80], uint8_t target) {
  struct prog p = {0};
  int proto4 = (int)htons(ETH_P_IP);
  int proto6 = (int)htons(ETH_P_IPV6);

  /* Save skb in r6 and zero the 32-byte stack buffer for strict verifiers. */
  emit(&p, MOV64_REG(BPF_REG_6, BPF_REG_1));
  emit(&p, ST_MEM(BPF_DW, BPF_REG_10, -8, 0));
  emit(&p, ST_MEM(BPF_DW, BPF_REG_10, -16, 0));
  emit(&p, ST_MEM(BPF_DW, BPF_REG_10, -24, 0));
  emit(&p, ST_MEM(BPF_DW, BPF_REG_10, -32, 0));

  emit(&p, LDX_MEM(BPF_W, BPF_REG_0, BPF_REG_6,
                   (int16_t)offsetof(struct __sk_buff, protocol)));
  size_t jmp_v4 = p.n;
  emit(&p, JMP_IMM(BPF_JEQ, BPF_REG_0, proto4, 0));
  size_t jmp_v6 = p.n;
  emit(&p, JMP_IMM(BPF_JEQ, BPF_REG_0, proto6, 0));
  emit_out(&p, JMP_A(0));

  /* IPv4: load 20-byte header to [fp-24..-5]; ttl at -16, proto at -15,
   * daddr[0] at -8. Writing target to -16 and reading 16 bits back at -16
   * preserves host endianness for bpf_l3_csum_replace. */
  p.insns[jmp_v4].off = (int16_t)(p.n - jmp_v4 - 1);
  emit(&p, MOV64_REG(BPF_REG_1, BPF_REG_6));
  emit(&p, MOV64_IMM(BPF_REG_2, ETH_HLEN));
  emit(&p, MOV64_REG(BPF_REG_3, BPF_REG_10));
  emit(&p, ADD64_IMM(BPF_REG_3, -24));
  emit(&p, MOV64_IMM(BPF_REG_4, 20));
  emit(&p, CALL(BPF_FUNC_skb_load_bytes));
  emit_out(&p, JMP_IMM(BPF_JNE, BPF_REG_0, 0, 0));

  emit(&p, LDX_MEM(BPF_B, BPF_REG_1, BPF_REG_10, -16));
  emit_out(&p, JMP_IMM(BPF_JLE, BPF_REG_1, 1, 0));
  emit_out(&p, JMP_IMM(BPF_JEQ, BPF_REG_1, target, 0));
  emit(&p, LDX_MEM(BPF_B, BPF_REG_1, BPF_REG_10, -8));
  emit_out(&p, JMP_IMM(BPF_JGE, BPF_REG_1, 224, 0));

  emit(&p, LDX_MEM(BPF_H, BPF_REG_3, BPF_REG_10, -16));
  emit(&p, ST_MEM(BPF_B, BPF_REG_10, -16, target));
  emit(&p, LDX_MEM(BPF_H, BPF_REG_4, BPF_REG_10, -16));
  emit(&p, MOV64_REG(BPF_REG_1, BPF_REG_6));
  emit(&p, MOV64_IMM(BPF_REG_2, ETH_HLEN + 10));
  emit(&p, MOV64_IMM(BPF_REG_5, 2));
  emit(&p, CALL(BPF_FUNC_l3_csum_replace));
  emit_out(&p, JMP_IMM(BPF_JNE, BPF_REG_0, 0, 0));

  emit(&p, MOV64_REG(BPF_REG_1, BPF_REG_6));
  emit(&p, MOV64_IMM(BPF_REG_2, ETH_HLEN + 8));
  emit(&p, MOV64_REG(BPF_REG_3, BPF_REG_10));
  emit(&p, ADD64_IMM(BPF_REG_3, -16));
  emit(&p, MOV64_IMM(BPF_REG_4, 1));
  emit(&p, MOV64_IMM(BPF_REG_5, 0));
  emit(&p, CALL(BPF_FUNC_skb_store_bytes));
  emit_out(&p, JMP_A(0));

  /* IPv6: load first 25 bytes to [fp-32..-8]; hop_limit at -25, daddr[0]
   * at -8. IPv6 has no header checksum. */
  p.insns[jmp_v6].off = (int16_t)(p.n - jmp_v6 - 1);
  emit(&p, MOV64_REG(BPF_REG_1, BPF_REG_6));
  emit(&p, MOV64_IMM(BPF_REG_2, ETH_HLEN));
  emit(&p, MOV64_REG(BPF_REG_3, BPF_REG_10));
  emit(&p, ADD64_IMM(BPF_REG_3, -32));
  emit(&p, MOV64_IMM(BPF_REG_4, 25));
  emit(&p, CALL(BPF_FUNC_skb_load_bytes));
  emit_out(&p, JMP_IMM(BPF_JNE, BPF_REG_0, 0, 0));

  emit(&p, LDX_MEM(BPF_B, BPF_REG_1, BPF_REG_10, -25));
  emit_out(&p, JMP_IMM(BPF_JLE, BPF_REG_1, 1, 0));
  emit_out(&p, JMP_IMM(BPF_JEQ, BPF_REG_1, 255, 0));
  emit_out(&p, JMP_IMM(BPF_JEQ, BPF_REG_1, target, 0));
  emit(&p, LDX_MEM(BPF_B, BPF_REG_1, BPF_REG_10, -8));
  emit_out(&p, JMP_IMM(BPF_JEQ, BPF_REG_1, 0xff, 0));
  emit_out(&p, JMP_IMM(BPF_JEQ, BPF_REG_1, 0xfe, 0));

  emit(&p, ST_MEM(BPF_B, BPF_REG_10, -25, target));
  emit(&p, MOV64_REG(BPF_REG_1, BPF_REG_6));
  emit(&p, MOV64_IMM(BPF_REG_2, ETH_HLEN + 7));
  emit(&p, MOV64_REG(BPF_REG_3, BPF_REG_10));
  emit(&p, ADD64_IMM(BPF_REG_3, -25));
  emit(&p, MOV64_IMM(BPF_REG_4, 1));
  emit(&p, MOV64_IMM(BPF_REG_5, 0));
  emit(&p, CALL(BPF_FUNC_skb_store_bytes));

  size_t done = p.n;
  for (size_t i = 0; i < p.nexits; i++)
    p.insns[p.exits[i]].off = (int16_t)(done - p.exits[i] - 1);
  emit(&p, MOV64_IMM(BPF_REG_0, TC_ACT_UNSPEC));
  emit(&p, EXIT_INS());

  memcpy(out, p.insns, p.n * sizeof(out[0]));
  return p.n;
}

static int prog_load(uint8_t target) {
  struct bpf_insn insns[80];
  size_t n = build_prog(insns, target);
  union bpf_attr attr;
  memset(&attr, 0, sizeof(attr));
  attr.prog_type = BPF_PROG_TYPE_SCHED_CLS;
  attr.insn_cnt = (uint32_t)n;
  attr.insns = (uint64_t)(uintptr_t)insns;
  attr.license = (uint64_t)(uintptr_t)"GPL";
  long fd = syscall(__NR_bpf, BPF_PROG_LOAD, &attr, sizeof(attr));
  return fd < 0 ? -errno : (int)fd;
}

static struct tcmsg *tc_init(struct nl_req *r, int type, int flags,
                             unsigned ifindex, uint32_t handle,
                             uint32_t parent, uint32_t info) {
  struct tcmsg *t = nl_req_init(r, type, flags, sizeof(*t));
  t->tcm_family = AF_UNSPEC;
  t->tcm_ifindex = (int)ifindex;
  t->tcm_handle = handle;
  t->tcm_parent = parent;
  t->tcm_info = info;
  return t;
}

static int qdisc_clsact(struct nl *nl, unsigned ifindex, bool add) {
  struct nl_req r;
  tc_init(&r, add ? RTM_NEWQDISC : RTM_DELQDISC,
          add ? NLM_F_CREATE | NLM_F_EXCL : 0, ifindex,
          TC_H_MAKE(TC_H_CLSACT, 0), TC_H_CLSACT, 0);
  nl_attr_str(&r, TCA_KIND, "clsact");
  int ret = nl_talk(nl, &r);
  if (add && ret == -EEXIST)
    return 0;
  if (!add && (ret == -ENOENT || ret == -EINVAL || ret == -ENODEV))
    return 0;
  return ret;
}

static int filter_attach(struct nl *nl, unsigned ifindex, int prog_fd) {
  struct nl_req r;
  uint32_t info = TC_H_MAKE(BPF_TTL_PRIO << 16, htons(ETH_P_ALL));
  tc_init(&r, RTM_NEWTFILTER, NLM_F_CREATE | NLM_F_REPLACE, ifindex,
          BPF_TTL_HANDLE, TC_H_MAKE(TC_H_CLSACT, TC_H_MIN_INGRESS), info);
  nl_attr_str(&r, TCA_KIND, "bpf");
  struct rtattr *opts = nl_nest_begin(&r, TCA_OPTIONS);
  nl_attr_u32(&r, TCA_BPF_FD, (uint32_t)prog_fd);
  nl_attr_str(&r, TCA_BPF_NAME, BPF_TTL_NAME);
  nl_attr_u32(&r, TCA_BPF_FLAGS, TCA_BPF_FLAG_ACT_DIRECT);
  nl_nest_end(&r, opts);
  return nl_talk(nl, &r);
}

static void filter_del(struct nl *nl, unsigned ifindex) {
  struct nl_req r;
  uint32_t info = TC_H_MAKE(BPF_TTL_PRIO << 16, htons(ETH_P_ALL));
  tc_init(&r, RTM_DELTFILTER, 0, ifindex, BPF_TTL_HANDLE,
          TC_H_MAKE(TC_H_CLSACT, TC_H_MIN_INGRESS), info);
  nl_attr_str(&r, TCA_KIND, "bpf");
  nl_talk(nl, &r);
}

bool bpf_ttl_supported(void) {
  int fd = prog_load(65);
  if (fd < 0)
    return false;
  close(fd);
  return true;
}

int bpf_ttl_apply(const char *ifname, uint8_t target) {
  unsigned idx = if_nametoindex(ifname);
  if (!idx)
    return -ENODEV;
  int fd = prog_load(target);
  if (fd < 0)
    return fd;
  struct nl nl;
  int ret = nl_open(&nl);
  if (ret == 0) {
    ret = qdisc_clsact(&nl, idx, true);
    if (ret == 0)
      ret = filter_attach(&nl, idx, fd);
    nl_close(&nl);
  }
  close(fd);
  return ret;
}

struct seek_bpf {
  bool found;
};

static void seek_cb(const struct nlmsghdr *h, void *arg) {
  struct seek_bpf *s = arg;
  if (h->nlmsg_type != RTM_NEWTFILTER)
    return;
  struct tcmsg *t = NLMSG_DATA(h);
  if (t->tcm_handle != BPF_TTL_HANDLE || (t->tcm_info >> 16) != BPF_TTL_PRIO)
    return;
  struct rtattr *tb[TCA_MAX + 1];
  nl_parse(tb, TCA_MAX, (struct rtattr *)(t + 1),
           (int)(h->nlmsg_len - NLMSG_LENGTH(sizeof(*t))));
  if (tb[TCA_KIND] && !strcmp(RTA_DATA(tb[TCA_KIND]), "bpf"))
    s->found = true;
}

bool bpf_ttl_present(const char *ifname) {
  unsigned idx = if_nametoindex(ifname);
  if (!idx)
    return false;
  struct nl nl;
  if (nl_open(&nl) < 0)
    return false;
  struct nl_req r;
  tc_init(&r, RTM_GETTFILTER, 0, idx, 0,
          TC_H_MAKE(TC_H_CLSACT, TC_H_MIN_INGRESS), 0);
  struct seek_bpf s = {false};
  int ret = nl_dump(&nl, &r, seek_cb, &s);
  nl_close(&nl);
  return ret == 0 && s.found;
}

void bpf_ttl_clear(const char *ifname) {
  unsigned idx = if_nametoindex(ifname);
  if (!idx)
    return;
  struct nl nl;
  if (nl_open(&nl) < 0)
    return;
  filter_del(&nl, idx);
  nl_close(&nl);
}

/* Remove Android Tethering's BPF offload ingress filters (pref 2 IPv6, pref 3
 * IPv4) on a USB tether interface so packets enter Linux routing (where our
 * pref 7011 rule sends them via the phone's normal APN / VPN instead of the
 * carrier DUN APN). */
void bpf_tether_offload_clear(const char *ifname) {
  unsigned idx = if_nametoindex(ifname);
  if (!idx)
    return;
  struct nl nl;
  if (nl_open(&nl) < 0)
    return;
  static const struct {
    uint32_t prio;
    uint16_t proto;
  } targets[] = {{2u, ETH_P_IPV6}, {3u, ETH_P_IP}};
  for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); i++) {
    struct nl_req r;
    uint32_t info = TC_H_MAKE(targets[i].prio << 16, htons(targets[i].proto));
    tc_init(&r, RTM_DELTFILTER, 0, idx, 1u,
            TC_H_MAKE(TC_H_CLSACT, TC_H_MIN_INGRESS), info);
    nl_attr_str(&r, TCA_KIND, "bpf");
    nl_talk(&nl, &r);
  }
  nl_close(&nl);
}
