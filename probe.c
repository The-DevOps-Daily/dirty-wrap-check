// probe.c: can this process attach kernel TLS (the "tls" upper layer protocol)
// to a TCP socket? That is the precondition CVE-2026-145930 (Dirty Wrap) needs.
// It never sets TLS keys, never calls splice() and never opens a target file
// (it reads /proc/self/status and, in bond mode, writes its own uid/gid maps).
// A successful attach is not proof that the kernel is exploitable.
//
//   probe ulp    attach TCP_ULP "tls" to a connected loopback socket
//   probe bond   in a new user + network namespace, create a bond interface
//                (bonding depends on tls, so a successful create loads tls)
//
// Output: one line of key=value pairs. uid is the effective uid. tls_before and
// tls_after say whether /sys/module/tls was visible (1), absent (0) or could
// not be checked (?). Exit 0 when the attach (ulp) or the create (bond)
// worked, 1 when it was refused, 2 on a setup error.

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/if_link.h>
#include <linux/rtnetlink.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef TCP_ULP
#define TCP_ULP 31
#endif

static const char *tls_loaded(void) {
  int saved = errno;
  const char *r = access("/sys/module/tls", F_OK) == 0 ? "1" : errno == ENOENT ? "0" : "?";
  errno = saved;
  return r;
}

static void status_field(const char *key, char *out, size_t n) {
  FILE *f = fopen("/proc/self/status", "r");
  char line[256];
  snprintf(out, n, "?");
  if (!f) return;
  while (fgets(line, sizeof line, f)) {
    size_t k = strlen(key);
    if (strncmp(line, key, k) == 0 && line[k] == ':') {
      char *v = line + k + 1;
      while (*v == ' ' || *v == '\t') v++;
      v[strcspn(v, "\n")] = 0;
      snprintf(out, n, "%s", v);
      break;
    }
  }
  fclose(f);
}

static void header(const char *mode) {
  char cap[32], sec[8];
  status_field("CapEff", cap, sizeof cap);
  status_field("Seccomp", sec, sizeof sec);
  printf("mode=%s uid=%d capeff=%s seccomp=%s tls_before=%s", mode,
         (int)geteuid(), cap, sec, tls_loaded());
}

static int do_ulp(void) {
  struct sockaddr_in a = {.sin_family = AF_INET,
                          .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  socklen_t al = sizeof a;
  int l = socket(AF_INET, SOCK_STREAM, 0);
  if (l < 0 || bind(l, (struct sockaddr *)&a, sizeof a) < 0 || listen(l, 1) < 0 ||
      getsockname(l, (struct sockaddr *)&a, &al) < 0) {
    printf(" setup_error=%s\n", strerror(errno));
    return 2;
  }
  int c = socket(AF_INET, SOCK_STREAM, 0);
  if (c < 0 || connect(c, (struct sockaddr *)&a, sizeof a) < 0) {
    printf(" setup_error=%s\n", strerror(errno));
    return 2;
  }
  int s = accept(l, NULL, NULL);
  if (s < 0) {
    printf(" setup_error=accept:%s\n", strerror(errno));
    return 2;
  }
  int r = setsockopt(c, IPPROTO_TCP, TCP_ULP, "tls", 3);
  int e = errno;
  char ulp[16] = "";
  socklen_t ul = sizeof ulp;
  if (r == 0 && getsockopt(c, IPPROTO_TCP, TCP_ULP, ulp, &ul) < 0)
    snprintf(ulp, sizeof ulp, "error");
  printf(" ulp=%s errno=%s getsockopt_ulp=%s tls_after=%s\n",
         r == 0 ? "ok" : "refused", r == 0 ? "0" : strerrorname_np(e),
         ulp[0] ? ulp : "-", tls_loaded());
  close(c);
  close(s);
  close(l);
  return r == 0 ? 0 : 1;
}

static int write_file(const char *p, const char *s) {
  int fd = open(p, O_WRONLY);
  if (fd < 0) return -1;
  int r = write(fd, s, strlen(s)) == (ssize_t)strlen(s) ? 0 : -1;
  close(fd);
  return r;
}

static int do_bond(void) {
  uid_t uid = geteuid();
  gid_t gid = getegid();
  if (unshare(CLONE_NEWUSER | CLONE_NEWNET) < 0) {
    // save errno first: tls_loaded() calls access(), which overwrites it
    int e = errno;
    printf(" unshare=refused errno=%s bond=not_tried tls_after=%s\n",
           strerrorname_np(e), tls_loaded());
    return 1;
  }
  char m[64];
  int maps = write_file("/proc/self/setgroups", "deny") == 0;
  snprintf(m, sizeof m, "0 %d 1", (int)uid);
  maps &= write_file("/proc/self/uid_map", m) == 0;
  snprintf(m, sizeof m, "0 %d 1", (int)gid);
  maps &= write_file("/proc/self/gid_map", m) == 0;
  printf(" unshare=ok maps=%s", maps ? "ok" : "failed");

  struct {
    struct nlmsghdr nh;
    struct ifinfomsg ifi;
    char buf[256];
  } req;
  memset(&req, 0, sizeof req);
  req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
  req.nh.nlmsg_type = RTM_NEWLINK;
  req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK;
  req.ifi.ifi_family = AF_UNSPEC;

  struct rtattr *rta = (struct rtattr *)((char *)&req + NLMSG_ALIGN(req.nh.nlmsg_len));
  rta->rta_type = IFLA_IFNAME;
  rta->rta_len = RTA_LENGTH(sizeof "dwprobe0");
  memcpy(RTA_DATA(rta), "dwprobe0", sizeof "dwprobe0");
  req.nh.nlmsg_len = NLMSG_ALIGN(req.nh.nlmsg_len) + RTA_ALIGN(rta->rta_len);

  struct rtattr *li = (struct rtattr *)((char *)&req + NLMSG_ALIGN(req.nh.nlmsg_len));
  li->rta_type = IFLA_LINKINFO;
  struct rtattr *kind = RTA_DATA(li);
  kind->rta_type = IFLA_INFO_KIND;
  kind->rta_len = RTA_LENGTH(sizeof "bond");
  memcpy(RTA_DATA(kind), "bond", sizeof "bond");
  li->rta_len = RTA_LENGTH(RTA_ALIGN(kind->rta_len));
  req.nh.nlmsg_len = NLMSG_ALIGN(req.nh.nlmsg_len) + RTA_ALIGN(li->rta_len);

  int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
  if (fd < 0 || send(fd, &req, req.nh.nlmsg_len, 0) < 0) {
    printf(" setup_error=netlink:%s\n", strerror(errno));
    return 2;
  }
  char resp[4096];
  int n = recv(fd, resp, sizeof resp, 0);
  int re = errno;
  struct nlmsghdr *h = (struct nlmsghdr *)resp;
  if (n < 0 || !NLMSG_OK(h, (unsigned)n) || h->nlmsg_type != NLMSG_ERROR ||
      h->nlmsg_len < NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
    printf(" setup_error=netlink_reply:%s\n", n < 0 ? strerror(re) : "unexpected");
    close(fd);
    return 2;
  }
  int err = ((struct nlmsgerr *)NLMSG_DATA(h))->error;
  close(fd);
  printf(" bond=%s errno=%s tls_after=%s\n", err == 0 ? "created" : "refused",
         err == 0 ? "0" : strerrorname_np(-err), tls_loaded());
  return err == 0 ? 0 : 1;
}

int main(int argc, char **argv) {
  const char *mode = argc > 1 ? argv[1] : "ulp";
  setvbuf(stdout, NULL, _IONBF, 0);
  if (strcmp(mode, "ulp") == 0) {
    header(mode);
    return do_ulp();
  }
  if (strcmp(mode, "bond") == 0) {
    header(mode);
    return do_bond();
  }
  fprintf(stderr, "usage: %s [ulp|bond]\n", argv[0]);
  return 2;
}
