#!/usr/bin/env python3
"""核对一个 IP 的归属：发布它的网络（ASN）、反向域名、ARIN 的逐层登记。只用标准库，只读查询。

用法：
    python3 ipcheck.py 8.8.8.8     查指定 IP
    python3 ipcheck.py             查当前出口 IP

数据来源：ipinfo.io 免费接口、ARIN RDAP。
名称只按第一个词粗略比较，是不是同一家公司要自己判断。
免费接口不返回 AS Type、Company 和匿名标记，按最后一行的网址在网页上看。
"""
import ipaddress
import json
import re
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

ARIN = "rdap.arin.net"
OTHER_RIR = {"rdap.db.ripe.net": "RIPE NCC（欧洲、中东）", "rdap.apnic.net": "APNIC（亚太）",
             "rdap.lacnic.net": "LACNIC（拉丁美洲）", "rdap.afrinic.net": "AFRINIC（非洲）"}
KINDS = {"DIRECT ALLOCATION": "直接分配", "DIRECT ASSIGNMENT": "直接指派",
         "ALLOCATION": "转分配", "REALLOCATION": "转分配", "ASSIGNMENT": "转指派", "REASSIGNMENT": "转指派"}
SKIP = {"the", "a", "an", "city", "town", "county", "of"}
MAX_LAYERS = 8


def fetch(url):
    """返回 (内容, 跳转后的网址)"""
    req = urllib.request.Request(url, headers={"Accept": "application/rdap+json, application/json", "User-Agent": "ipcheck"})
    for last in (False, True):         # 连接被断开时重试一次
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                return json.loads(r.read().decode("utf-8", "replace")), r.geturl()
        except urllib.error.HTTPError:
            raise
        except OSError:
            if last:
                raise
            time.sleep(1)


def first_word(name):
    """Verizon Business 和 Verizon Communications Inc. 都得到 verizon"""
    words = [w for w in re.findall(r"[a-z0-9&]+", name.lower()) if w not in SKIP]
    return words[0] if words else name.lower()


def registrant(data):
    for e in data.get("entities", []):
        if "registrant" in e.get("roles", []):
            for item in e.get("vcardArray", [None, []])[1]:
                if item[0] == "fn":
                    return item[3]
    return ""


def registration(ip):
    """从最底一层往上查。返回 (各层 [(登记人, 类型, 网段名)], 没查完的原因, 其他地区登记机构的名字)"""
    data, final = fetch("https://%s/registry/ip/%s" % (ARIN, ip))
    host = urlsplit(final).hostname
    if host != ARIN:
        return [], "", OTHER_RIR.get(host, host)
    layers, seen = [], set()
    while data and data.get("type") and data.get("handle") not in seen and len(layers) < MAX_LAYERS:
        seen.add(data.get("handle"))
        kind, parent = data["type"], data.get("parentHandle")
        layers.append((registrant(data), KINDS.get(kind, kind), data.get("name", "")))
        if kind.startswith("DIRECT"):
            return layers, "", None
        if not parent:
            break
        # 上下两层可能是同一段地址，按编号查才不会查回自己
        try:
            found = fetch("https://%s/registry/ips?handle=%s" % (ARIN, parent))[0].get("ipSearchResults", [])
        except (OSError, ValueError) as e:
            return layers, "上一层查询失败：" + why(e), None
        data = next((x for x in found if x.get("handle") == parent), None)
    return layers, "上一层没有查到", None


def why(e):
    if isinstance(e, urllib.error.HTTPError):
        return {404: "没有这个地址的记录", 429: "查询次数超过限制，稍后再试"}.get(e.code, "HTTP %d" % e.code)
    return "返回的内容无法识别" if isinstance(e, ValueError) else str(getattr(e, "reason", e))


def compare(asname, layers, unfinished):
    if not asname:
        return "没有查到 ASN，无法比较。"
    if not all(owner for owner, _, _ in layers):
        return "有一层没有登记人名称，无法比较。"
    others = []
    for owner, _, _ in layers:
        if first_word(owner) != first_word(asname) and owner not in others:
            others.append(owner)
    if others:
        text = "名称不同：ASN 是 %s，登记人有 %s。可能是地址登记给了别家，也可能是同一家公司的不同名称，请自己核对。" % (asname, "、".join(others))
    else:
        text = "名称一致：ASN 和各层登记人的名称相符。"
    return text + "结果不完整，" + unfinished + "。" if unfinished else text


def main():
    arg = sys.argv[1] if len(sys.argv) > 1 else ""
    if arg:
        try:
            if not ipaddress.ip_address(arg).is_global:
                sys.exit("这是内网或保留地址，没有归属可查：" + arg)
        except ValueError:
            sys.exit("不是有效的 IP：" + arg)
    try:
        info = fetch("https://ipinfo.io/" + (arg + "/json" if arg else "json"))[0]
    except (OSError, ValueError) as e:
        sys.exit("ipinfo.io 查询失败：" + why(e))
    ip = info.get("ip", arg)
    asn, _, asname = info.get("org", "").partition(" ")
    print("IP        ", ip)
    print("ASN       ", asn or "—", asname)
    print("反向域名  ", info.get("hostname") or "接口没有返回，可以用 dig -x 再查")
    try:
        layers, unfinished, other = registration(ip)
    except (OSError, ValueError) as e:
        print("ARIN 登记  查询失败，这次没有核对登记：" + why(e))
    else:
        if other:
            print("ARIN 登记  不归 ARIN 管，登记在 " + other)
        for i, (owner, kind, name) in enumerate(layers):
            print("ARIN 登记 " if i == 0 else "  上一层  ", "%s（%s，%s）" % (owner or "没有名称", kind, name))
        if layers:
            print("名称比较  ", compare(asname, layers, unfinished))
        elif not other:
            print("ARIN 登记  没有查到登记人")
    print("还要看    ", "https://ipinfo.io/%s 上的 Company、AS Type 和 Anonymization" % ip)


if __name__ == "__main__":
    main()
