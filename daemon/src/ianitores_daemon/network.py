"""Container-local firewall rules, installed before starting each tunnel."""

import asyncio
import ipaddress
import json

from .config import Invalid, interface, ipv4_network


async def command(*args):
    proc = await asyncio.create_subprocess_exec(*args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), 10)
    except BaseException:
        if proc.returncode is None:
            proc.kill()
        await proc.wait()
        raise
    if proc.returncode:
        raise RuntimeError("Network command failed")
    return out


class Network:
    def __init__(self):
        self.rules = {}
        self.protected = []

    async def discover(self):
        routes = json.loads(await command("/usr/sbin/ip", "-j", "-4", "route", "show", "table", "all"))
        self.protected = [ipv4_network(r["dst"]) for r in routes if r.get("scope") == "link" and r.get("dev", "").startswith(("eth", "en")) and r.get("dst") not in (None, "default") and "/" in r["dst"]]

    def validate(self, config):
        networks = [ipv4_network(config["subnet"])] + [ipv4_network(n) for n in config["allowed_destinations"]]
        if any(a.overlaps(b) for a in networks for b in self.protected):
            raise Invalid("VPN networks overlap a directly connected container network")

    async def install(self, ident, config):
        self.validate(config)
        await self.remove(ident)
        dev = interface(ident)
        # Insert deny rules first; allow rules then precede them. No client-to-client.
        rules = [("filter", "INPUT", ["-i", dev, "-j", "DROP"]),
                 ("filter", "FORWARD", ["-i", dev, "-j", "DROP"]),
                 ("filter", "FORWARD", ["-o", dev, "-j", "DROP"]),
                 ("filter", "FORWARD", ["-o", dev, "-d", config["subnet"], "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"])]
        for dest in config["allowed_destinations"]:
            rules += [("filter", "FORWARD", ["-i", dev, "-s", config["subnet"], "-d", dest, "-j", "ACCEPT"]),
                      ("nat", "POSTROUTING", ["-s", config["subnet"], "-d", dest, "-j", "MASQUERADE"])]
        self.rules[ident] = []
        try:
            for chain, direction in (("INPUT", "-i"), ("FORWARD", "-i"), ("FORWARD", "-o")):
                args = [direction, dev, "-j", "DROP"]
                await command("/usr/sbin/ip6tables", "-w", "5", "-I", chain, "1", *args)
                self.rules[ident].append(("ipv6", chain, args))
            for table, chain, args in rules:
                await command("/usr/sbin/iptables", "-w", "5", "-t", table, "-I", chain, "1", *args)
                self.rules[ident].append((table, chain, args))
        except BaseException:
            await self.remove(ident)
            raise

    async def remove(self, ident):
        # Retain failed deletions so later cleanup can retry them.
        remaining = []
        for table, chain, args in reversed(self.rules.get(ident, [])):
            try:
                if table == "ipv6":
                    await command("/usr/sbin/ip6tables", "-w", "5", "-D", chain, *args)
                else:
                    await command("/usr/sbin/iptables", "-w", "5", "-t", table, "-D", chain, *args)
            except Exception:
                remaining.append((table, chain, args))
        self.rules[ident] = list(reversed(remaining))
        if remaining:
            raise RuntimeError("Firewall cleanup failed")
