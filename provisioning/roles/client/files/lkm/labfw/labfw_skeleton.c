/*
 * Starter code for Task 2 (Linux Firewall Exploration Lab).
 *
 *   cp labfw_skeleton.c labfw.c     # then edit labfw.c
 *   make
 *   sudo insmod labfw.ko
 *   sudo rmmod labfw
 *
 * The module name must stay "labfw" so that the self-check script can find it.
 *
 * WARNING: this starter code accepts every packet. Keep it that way for all
 * traffic you do not want to block. A hook that returns NF_DROP for everything
 * will cut your own console/SSH session and lock you out of the machine.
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

    /* TODO: inspect iph->daddr, iph->protocol and the TCP/ICMP header and
     *       return NF_DROP for the packets that must be blocked.          */

    return NF_ACCEPT;
}

static unsigned int filter_in(void *priv, struct sk_buff *skb,
                              const struct nf_hook_state *state)
{
    struct iphdr *iph;

    if (!skb)
        return NF_ACCEPT;
    iph = ip_hdr(skb);

    /* TODO: inspect iph->saddr, iph->protocol and the TCP/ICMP header. */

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
