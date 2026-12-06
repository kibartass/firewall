/*
 * Instructor reference solution for Task 2 (labfw).
 *
 * Rules (hard-coded, as allowed by the lab handout):
 *   OUT  tcp  -> 1.2.20.5:23      A to B telnet
 *   OUT  tcp  -> 1.2.40.10:8080   A to the external news site
 *   OUT  icmp echo-request -> 1.2.20.5
 *   IN   tcp  <- 1.2.20.5 dport 23   B to A telnet
 *   IN   icmp echo-request <- 1.2.20.5
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/version.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/icmp.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <net/net_namespace.h>

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Lab packet filter");

/* Build a network-byte-order IPv4 address: IPV4(1, 2, 20, 5) is 1.2.20.5 */
#define IPV4(a, b, c, d) \
    htonl(((u32)(a) << 24) | ((u32)(b) << 16) | ((u32)(c) << 8) | (u32)(d))

static struct nf_hook_ops hook_out; /* packets leaving this machine  */
static struct nf_hook_ops hook_in;  /* packets arriving at this machine */

static unsigned int filter_out(void *priv, struct sk_buff *skb,
                               const struct nf_hook_state *state)
{
    struct iphdr *iph;

    if (!skb)
        return NF_ACCEPT;
    iph = ip_hdr(skb);

    if (iph->protocol == IPPROTO_TCP) {
        struct tcphdr _th, *th;

        th = skb_header_pointer(skb, iph->ihl * 4, sizeof(_th), &_th);
        if (th) {
            if (iph->daddr == IPV4(1, 2, 20, 5) && ntohs(th->dest) == 23)
                return NF_DROP;
            if (iph->daddr == IPV4(1, 2, 40, 10) && ntohs(th->dest) == 8080)
                return NF_DROP;
        }
    } else if (iph->protocol == IPPROTO_ICMP) {
        struct icmphdr _ih, *ih;

        ih = skb_header_pointer(skb, iph->ihl * 4, sizeof(_ih), &_ih);
        if (ih && ih->type == ICMP_ECHO && iph->daddr == IPV4(1, 2, 20, 5))
            return NF_DROP;
    }

    return NF_ACCEPT;
}

static unsigned int filter_in(void *priv, struct sk_buff *skb,
                              const struct nf_hook_state *state)
{
    struct iphdr *iph;

    if (!skb)
        return NF_ACCEPT;
    iph = ip_hdr(skb);

    if (iph->saddr != IPV4(1, 2, 20, 5))
        return NF_ACCEPT;

    if (iph->protocol == IPPROTO_TCP) {
        struct tcphdr _th, *th;

        th = skb_header_pointer(skb, iph->ihl * 4, sizeof(_th), &_th);
        if (th && ntohs(th->dest) == 23)
            return NF_DROP;
    } else if (iph->protocol == IPPROTO_ICMP) {
        struct icmphdr _ih, *ih;

        ih = skb_header_pointer(skb, iph->ihl * 4, sizeof(_ih), &_ih);
        if (ih && ih->type == ICMP_ECHO)
            return NF_DROP;
    }

    return NF_ACCEPT;
}

static int register_hook(struct nf_hook_ops *ops)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 13, 0)
    return nf_register_net_hook(&init_net, ops);
#else
    return nf_register_hook(ops);
#endif
}

static void unregister_hook(struct nf_hook_ops *ops)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 13, 0)
    nf_unregister_net_hook(&init_net, ops);
#else
    nf_unregister_hook(ops);
#endif
}

static int __init labfw_init(void)
{
    int ret;

    hook_out.hook = filter_out;
    hook_out.hooknum = NF_INET_LOCAL_OUT;
    hook_out.pf = NFPROTO_IPV4;
    hook_out.priority = NF_IP_PRI_FIRST;

    hook_in.hook = filter_in;
    hook_in.hooknum = NF_INET_LOCAL_IN;
    hook_in.pf = NFPROTO_IPV4;
    hook_in.priority = NF_IP_PRI_FIRST;

    ret = register_hook(&hook_out);
    if (ret)
        return ret;
    ret = register_hook(&hook_in);
    if (ret) {
        unregister_hook(&hook_out);
        return ret;
    }
    printk(KERN_INFO "labfw: loaded\n");
    return 0;
}

static void __exit labfw_exit(void)
{
    unregister_hook(&hook_in);
    unregister_hook(&hook_out);
    printk(KERN_INFO "labfw: unloaded\n");
}

module_init(labfw_init);
module_exit(labfw_exit);
