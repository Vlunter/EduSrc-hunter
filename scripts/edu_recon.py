#!/usr/bin/env python3
"""
Edu-SRC-Hunter Phase 2: 被动资产搜集 (Recon)
功能：子域名枚举 + 存活验证 + Dork生成 + 资产汇总
用法：
  python edu_recon.py -d example.edu.cn -o results/
  python edu_recon.py -d example.edu.cn -o results/ --verify --dorks --format json
"""

import argparse
import os
import sys
import time
import json
import socket
import urllib3
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

# 禁用SSL警告（edu常有自签证书）
urllib3.disable_warnings()

try:
    import requests
except ImportError:
    print("[!] 缺少requests库, 请执行: pip install requests")
    sys.exit(1)

# ============================================================
# 配置区域
# ============================================================

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

# 内置子域名字典(教育行业高频子域名前缀)
BUILTIN_SUBDOMAINS = [
    # 基础设施
    "www", "mail", "ftp", "vpn", "proxy", "dns", "dhcp",
    "ns1", "ns2", "mx", "gw", "gateway",
    # Web服务
    "web", "www2", "web1", "web2", "portal", "home", "index",
    "app", "api", "m", "mobile", "wap", "h5", "touch",
    # 管理后台
    "admin", "manage", "manager", "console", "backend", "system",
    "oa", "office", "oasys", "oaoffice",
    # 教务相关
    "jw", "jwglxt", "jwweb", "jiaowu", "xk", "xuanke", "course",
    "zk", "zhengkao", "graduate", "yjs", "yanjiusheng",
    # 图书馆
    "lib", "library", "libopac", "opac", "tsg", "book",
    # 一卡通/后勤
    "card", "ecard", "ykt", "hq", "houqin", "hqjt",
    "pay", "payment", "zf", "zfcg",
    # 信息中心
    "nic", "info", "it", "cnc", "xxzx", "xxhj",
    # 新闻/宣传
    "news", "bks", "cms", "article", "blog", "bbs", "forum",
    # 邮件系统
    "email", "exmail", "coremail", "imap", "smtp", "pop",
    # VPN/远程
    "sslvpn", "webvpn", "remote", "rdp", "jump",
    # 测试/开发环境
    "test", "dev", "staging", "beta", "demo", "pre",
    "uat", "sit", "lab", "ci", "build",
    # 数据/统计
    "data", "bi", "report", "stat", "analysis", "bigdata",
    # 其他edu特色
    "cas", "sso", "auth", "passport", "idp",
    "pan", "cloud", "disk", "netdisk", "share",
    "video", "live", "stream", "vod", "icve", "mooc",
    "hr", "rsc", "renshi", "zhaopin", "job",
    "cw", "cwc", "caiwu", "finance", "kycw",
    "sb", "shebei", "assets", "zc", "zichan",
    "dj", "dangjian", "tw", "tuangwei", "xl", "xinli",
    "kyc", "keyan", "research", "science", "xszz",
    "zs", "zhaosheng", "enroll", "admission",
    "jy", "jiaoyu", "jyj", "continue", "cjhx",
    "alumni", "xyh", "foundation", "edu", "eduadmin",
]

# Google Dork模板(教育行业专用)
DORK_TEMPLATES = [
    # ====== A: 登录页/后台搜索 ======
    'site:{domain} login',
    'site:{domain} inurl:login',
    'site:{domain} inurl:admin',
    'site:{domain} intitle:"系统登录"',
    'site:{domain} intitle:"管理后台"',
    'site:{domain} intitle:"用户登录"',
    # intext管理后台全关键词(高命中率)
    'site:{domain} intext:"管理" OR "后台" OR "登陆" OR "用户名" OR "密码" OR "系统" OR "帐号" OR "操作手册" OR "使用手册" OR "操作视频" OR "演示视频" OR "白皮书"',
    'site:{domain} intext:"验证码"',

    # ====== B: EDU默认密码/账号泄露 (来自实战搜集) ======
    'site:{domain} ("默认密码" OR "初始密码" OR "学号" OR "工号")',
    'site:{domain} ("默认密码" OR "学号" OR "工号")',  # 简化版
    # 操作手册/白皮书常含默认凭据说明
    'site:{domain} intext:"操作手册" | "使用手册" | "操作视频" | "使用视频" | "演示视频" | "白皮书"',

    # ====== C: 敏感文件泄露 ======
    'site:{domain} filetype:sql',
    'site:{domain} filetype:bak',
    'site:{domain} filetype:conf "password"',
    'site:{domain} filetype:txt "账号"',
    'site:{domain} filetype:ini "password"',
    'site:{domain} filetype:xml "password"',
    'site:{domain} filetype:properties "password"',
    'site:{domain} filetype:yml "password" OR filetype:yaml "password"',
    'site:{domain} filetype:env',
    'site:{domain} filetype:log "error" OR "exception"',
    # 临时文件和备份
    'site:{domain} inurl:temp OR inurl:tmp OR inurl:backup OR inurl:bak',
    # 目录遍历
    'site:{domain} intitle:"index of"',
    'site:{domain} intitle:"index of" ("parent directory" OR admin OR config OR database OR password)',
    # Git/SVN泄露
    'site:{domain} inurl:.git/config OR inurl:.svn/entries',

    # ====== D: 技术栈识别 ======
    'site:{domain} inurl:jsp',
    'site:{domain} inurl:asp OR inurl:aspx',
    'site:{domain} inurl:php',
    'site:{domain} inurl:do',  # Struts2框架
    'site:{domain} inurl:action',  # WebWork/Struts

    # ====== E: 特定组件搜索 ======
    'site:{domain} "致远" OR "seeyon"',
    'site:{domain} "泛微" OR "weaver"',
    'site:{domain} "用友" OR "UFIDA"',
    'site:{domain} "通达" OR "tongda"',
    'site:{domain} "正方" OR "金智" OR "强智"',
    'site:{domain} "Coremail"',
    'site:{domain} "phpMyAdmin" OR "phpmyadmin"',
    'site:{domain} "Swagger" OR "swagger-ui"',
    'site:{domain} "Apache Tomcat"',
    'site:{domain} "Druid"',
    'site:{domain} "Nacos" OR "配置管理"',
    'site:{domain} "深信服" OR "SSL VPN" OR "sangfor"',  # VPN

    # ====== F: 中间件/框架 ======
    'site:{domain} "Spring Boot"',
    'site:{domain} "JBoss" OR "WildFly"',
    'site:{domain} "WordPress"',
    'site:{domain} "Jetty" OR "WebLogic" OR "Resin"',  # 其他Java中间件

    # ====== G: API暴露 ======
    'site:{domain} inurl:api',
    'site:{domain} inurl:api/v1',
    'site:{domain} inurl:swagger',
    'site:{domain} inurl:actuator',
    'site:{domain} inurl:druid/index',
    'site:{domain} inurl:rest OR inurl:service',
    'site:{domain} "API Documentation" OR "OpenAPI"',

    # ====== H: 学籍/PII信息搜集 (Edu专属高价值) ======
    # 学号直接出现在页面中(最常见)
    'site:{domain} "2024" intext:"学号" OR intext:"202400"',
    'site:{domain} "学号：" -filetype:pdf',
    'site:{domain} "2024级" intext:"名单"',
    # 学生名单/公示
    'site:{domain} ("公示" OR "名单") ("学生" OR "本科生")',
    'site:{domain} ("奖学金" OR "助学金" OR "评优") ("公示" OR "名单")',
    # 身份证信息
    'site:{domain} intext:"身份证" (filetype:pdf OR filetype:xls OR filetype:doc)',
    'site:{domain} filetype:xls "学号" "身份证"',
    'site:{domain} "sfz" (filetype:pdf OR filetype:xls OR filetype:doc)',
    'site:{domain} "学号" "姓名"',
    # 毕业生信息
    'site:{domain} "毕业生" ("名单" OR "公示")',
    'site:{domain} "学位" "授予" "公示"',
    # 教师信息
    'site:{domain} ("教师" OR "教职工") ("简介" OR "名录" OR "通讯录")',

    # ====== I: 高价值公示页面 (含学号+姓名+敏感信息) ======
    # 转专业公示 → 含 学号+姓名+原专业+转入专业
    'site:{domain} "转专业" "公示" "学号"',
    # 奖学金/助学金公示 → 含 学号+姓名+困难等级
    'site:{domain} ("奖学金" OR "助学金") "公示" "学号"',
    # 推免研究生公示 → 含 学号+姓名+综合成绩
    'site:{domain} ("推免" OR "免试") "研究生" "公示"',
    # 优秀毕业生公示 → 含 学号+姓名+专业
    'site:{domain} "优秀毕业生" "公示" "学号"',
    # 困难学生认定 → 含 学号+姓名+家庭情况
    'site:{domain} "困难学生" "认定" "公示"',
    # 竞赛获奖公示 → 含 学号+姓名+指导老师
    'site:{domain} ("挑战杯" OR "互联网+" OR "数学建模") "公示"',
    # 党员发展公示 → 含 学号+姓名+班级
    'site:{domain} ("党员" OR "发展对象") "公示"',
    # 违纪处分公示 → 含 学号+姓名+处分原因
    'site:{domain} ("处分" OR "通报") "公示"',

    # ====== J: 文件型PII定向搜索 ======
    'site:{domain} filetype:pdf "学号"',
    'site:{domain} filetype:pdf "名单"',
    'site:{domain} filetype:pdf "公示"',
    'site:{domain} filetype:xls "学生"',
    'site:{domain} filetype:xlsx "名单"',
    'site:{domain} filetype:xls ("学号" OR "姓名" OR "身份证")',

    # ====== K: 测试/开发环境 (低安全防护) ======
    'site:{domain} ("test" OR "dev" OR "staging" OR "beta") ("登录" OR "login" OR "admin")',
    'site:{domain} inurl:test OR inurl:dev OR inurl:staging',
    'site:{domain} "demo" OR "演示"',
    'site:{domain} "DEBUG" OR "debug=true"',
    'site:{domain} "stack trace" OR "exception" OR "error"',
    'site:{domain} ("localhost" OR "127.0.0.1" OR "internal")',

    # ====== L: 子站定向搜索 (Edu特色子站枚举) ======
    # 信息中心 / 一表通(密码修改) / 图书馆 / 教务处 / 学生处
    'site:xxzx.{domain}',     # 信息中心
    'site:ywtb.{domain}',     # 一表通
    'site:lib.{domain}',      # 图书馆
    'site:jwc.{domain}',      # 教务处
    'site:xsc.{domain}',      # 学生处
    'site:cwc.{domain}',      # 财务处
    'site:rsc.{domain}',      # 人事处
    'site:nic.{domain}',      # 网络中心
    'site:mail.{domain}',     # 邮件系统
    'site:vpn.{domain}',      # VPN
    'site:oa.{domain}',       # OA办公
    'site:card.{domain}',     # 一卡通
    'site:kyc.{domain}',      # 科研处
    'site:zs.{domain}',       # 招生办
    'site:alumni.{domain}',   # 校友会',
]

# HTTP请求头
HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
}

# ============================================================
# 核心函数
# ============================================================


def resolve_domain(domain, timeout=5):
    """DNS解析域名获取IP"""
    try:
        ip = socket.gethostbyname(domain)
        return ip
    except socket.gaierror:
        return None
    except Exception:
        return None


def check_alive(domain, timeout=8):
    """检测域名是否存活(HTTP/HTTPS)"""
    protocols = ["https", "http"]
    for proto in protocols:
        url = f"{proto}://{domain}"
        try:
            r = requests.get(
                url,
                headers=HEADERS,
                timeout=timeout,
                allow_redirects=True,
                verify=False,
            )
            if r.status_code < 500:  # 排除服务器错误
                return {
                    "url": url,
                    "status_code": r.status_code,
                    "title": extract_title(r.text),
                    "size": len(r.text),
                    "final_url": r.url,
                    "server": r.headers.get("Server", ""),
                    "powered_by": r.headers.get("X-Powered-By", ""),
                }
        except requests.exceptions.SSLError:
            continue
        except requests.exceptions.ConnectionError:
            continue
        except requests.exceptions.Timeout:
            continue
        except Exception:
            continue
    return None


def extract_title(html):
    """从HTML提取title"""
    import re
    match = re.search(
        r"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL
    )
    if match:
        return match.group(1).strip()[:100]
    return ""


def enumerate_subdomains_builtin(domain):
    """使用内置字典枚举子域名"""
    subs = []
    for prefix in BUILTIN_SUBDOMAINS:
        sub = f"{prefix}.{domain}"
        subs.append(sub)
    return subs


def enumerate_subdomains_crtsh(domain):
    """从crt.sh证书透明度日志获取子域名(模拟)"""
    """
    注意: 实际生产环境中应该调用 crt.sh API:
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    但由于网络原因,这里提供离线模拟模式。
    用户也可以手动从 crt.sh 导出后放入自定义字典。
    """
    subs = []
    crtsh_url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        print(f"[*] 正在查询 crt.sh 证书透明度日志...")
        r = requests.get(crtsh_url, headers=HEADERS, timeout=30, verify=False)
        if r.status_code == 200:
            try:
                data = r.json()
                seen = set()
                for entry in data:
                    name_value = entry.get("name_value", "")
                    for name in name_value.split("\n"):
                        name = name.strip().lower()
                        if domain.lower() in name and name not in seen:
                            subs.append(name)
                            seen.add(name)
                print(f"[+] crt.sh 发现 {len(subs)} 个子域名")
            except (json.JSONDecodeError, KeyError):
                print(f"[-] crt.sh 返回数据解析失败")
        else:
            print(f"[-] crt.sh 查询失败: HTTP {r.status_code}")
    except Exception as e:
        print(f"[-] crt.sh 查询异常: {e}")
    return subs


def load_custom_wordlist(path):
    """加载自定义子域名字典"""
    subs = []
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    subs.append(line)
        print(f"[+] 加载自定义字典: {path} ({len(subs)} 条)")
    else:
        print(f"[-] 自定义字典不存在: {path}")
    return subs


def generate_dorks(domain):
    """生成Google Dork语句"""
    dorks = []
    for template in DORK_TEMPLATES:
        dork = template.format(domain=domain)
        dorks.append(dork)
    return dorks


def verify_targets(targets, threads=10, timeout=8):
    """批量验证目标存活状态"""
    alive = []
    total = len(targets)

    print(f"\n[*] 开始存活验证: {total} 个目标, {threads} 并发...")

    with ThreadPoolExecutor(max_workers=threads) as executor:
        future_to_target = {
            executor.submit(check_alive, target, timeout): target
            for target in targets
        }

        done_count = 0
        for future in as_completed(future_to_target):
            target = future_to_target[future]
            done_count += 1
            try:
                result = future.result()
                if result:
                    alive.append(result)
                    print(
                        f"  [+] [{done_count}/{total}] {target} -> "
                        f"HTTP {result['status_code']} "
                        f"({result['size']}B)"
                    )
                else:
                    if done_count % 50 == 0 or done_count == total:
                        print(f"  ... 已扫描 {done_count}/{total}")
            except Exception:
                pass

    print(f"\n[+] 存活验证完成: {len(alive)}/{total} 个目标存活")
    return alive


def save_results(results, output_dir, format_type="txt"):
    """保存结果到文件"""
    os.makedirs(output_dir, exist_ok=True)

    # 保存所有子域名
    all_subs_path = os.path.join(output_dir, "subs_all.txt")

    # 保存存活子域名
    alive_path = os.path.join(output_dir, "subs_alive.txt")

    # 保存JSON汇总
    summary_path = os.path.join(output_dir, "recon_summary.json")

    if isinstance(results, dict) and "all_subs" in results:
        # 完整结果格式
        all_subs = results["all_subs"]
        alive_data = results.get("alive", [])
        dorks = results.get("dorks", [])

        with open(all_subs_path, "w", encoding="utf-8") as f:
            for s in sorted(set(all_subs)):
                f.write(s + "\n")

        if alive_data:
            with open(alive_path, "w", encoding="utf-8") as f:
                for item in alive_data:
                    f.write(item.get("final_url", item.get("url", "").replace("https://", "").replace("http://", "")) + "\n")

        # Dork文件
        if dorks:
            dork_path = os.path.join(output_dir, "dork_queries.txt")
            with open(dork_path, "w", encoding="utf-8") as f:
                f.write("# Edu-SRC-Hunter 生成的 Google Dork 语句\n")
                f.write(f"# 目标: {results.get('domain', 'unknown')}\n")
                f.write(f"# 生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
                for d in dorks:
                    f.write(d + "\n")

        # JSON汇总
        summary = {
            "domain": results.get("domain"),
            "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "total_subdomains": len(all_subs),
            "unique_subdomains": len(set(all_subs)),
            "alive_count": len(alive_data),
            "alive_targets": alive_data,
            "dork_count": len(dorks),
        }
        with open(summary_path, "w", encoding="utf-8") as f:
            json.dump(summary, f, ensure_ascii=False, indent=2)

    print(f"\n[+] 结果已保存至: {os.path.abspath(output_dir)}")
    print(f"    - 所有子域名: {all_subs_path}")
    if os.path.exists(alive_path):
        print(f"    - 存活子域名: {alive_path}")
    print(f"    - JSON汇总:   {summary_path}")


# ============================================================
# 主流程
# ============================================================


def main():
    parser = argparse.ArgumentParser(
        description="Edu-SRC-Hunter Phase 2: 被动资产搜集",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  python edu_recon.py -d example.edu.cn -o results/
  python edu_recon.py -d example.edu.cn -o results/ --verify --dorks
  python edu_recon.py -d example.edu.cn -o results/ --format json --wordlist my_subs.txt
        """,
    )

    parser.add_argument("-d", "--domain", required=True, help="目标域名 (如: example.edu.cn)")
    parser.add_argument("-o", "--output", default="./results/", help="输出目录 (默认: ./results/)")
    parser.add_argument("--verify", action="store_true", help="是否进行存活验证")
    parser.add_argument("--dorks", action="store_true", help="是否生成Google Dork语句")
    parser.add_argument("--format", choices=["txt", "json"], default="txt", help="输出格式")
    parser.add_argument("--wordlist", default=None, help="自定义子域名字典路径")
    parser.add_argument("-t", "--threads", type=int, default=10, help="并发线程数 (默认: 10)")
    parser.add_argument("--timeout", type=int, default=8, help="请求超时秒数 (默认: 8)")

    args = parser.parse_args()

    domain = args.domain.strip().lower()
    output_dir = args.output

    print("=" * 60)
    print("  Edu-SRC-Hunter Phase 2: 被动资产搜集 (Recon)")
    print("=" * 60)
    print(f"  目标域名 : {domain}")
    print(f"  输出目录 : {output_dir}")
    print(f"  存活验证 : {'是' if args.verify else '否'}")
    print(f"  Dork生成 : {'是' if args.dorks else '否'}")
    print(f"  扫描开始 : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 60)

    start_time = time.time()

    # Step 1: 收集所有子域名
    print(f"\n[*] Stage 1: 子域名枚举")
    all_subs = []

    # 1a: 内置字典
    builtin_subs = enumerate_subdomains_builtin(domain)
    all_subs.extend(builtin_subs)
    print(f"  [+] 内置字典: {len(builtin_subs)} 条")

    # 1b: 自定义字典
    if args.wordlist:
        custom_subs = load_custom_wordlist(args.wordlist)
        all_subs.extend(custom_subs)

    # 1c: crt.sh (可选，需要网络)
    crtsh_subs = enumerate_subdomains_crtsh(domain)
    if crtsh_subs:
        all_subs.extend(crtsh_subs)

    # 去重
    all_subs = list(set(all_subs))
    print(f"  [*] 子域名收集完成: 共 {len(all_subs)} 个(去重后)")

    # Step 2: 存活验证
    alive_results = []
    if args.verify:
        print(f"\n[*] Stage 2: 存活验证")
        alive_results = verify_targets(all_subs, threads=args.threads, timeout=args.timeout)
    else:
        print(f"\n[*] 跳过存活验证 (--verify 未启用)")
        print(f"    提示: 所有 {len(all_subs)} 个子域名将直接进入下一阶段")

    # Step 3: 生成Dork语句
    dorks = []
    if args.dorks:
        print(f"\n[*] Stage 3: 生成Google Dork语句")
        dorks = generate_dorks(domain)
        print(f"  [+] 生成 {len(dorks)} 条Dork语句")

    # Step 4: 保存结果
    results = {
        "domain": domain,
        "all_subs": all_subs,
        "alive": alive_results,
        "dorks": dorks,
    }
    save_results(results, output_dir, args.format)

    # 统计摘要
    elapsed = time.time() - start_time
    print("\n" + "=" * 60)
    print("  扫描摘要")
    print("=" * 60)
    print(f"  目标域名     : {domain}")
    print(f"  总子域名数   : {len(all_subs)}")
    print(f"  存活数量     : {len(alive_results)}")
    print(f"  Dork语句数   : {len(dorks)}")
    print(f"  耗时         : {elapsed:.1f} 秒")
    print(f"  输出目录     : {os.path.abspath(output_dir)}")

    if alive_results:
        print(f"\n  [★] Top 10 高价值存活目标:")
        for i, item in enumerate(sorted(alive_results, key=lambda x: x["size"], reverse=True)[:10], 1):
            print(f"    {i}. {item['final_url']} | HTTP {item['status_code']} | {item['size']}B | {item['title'][:40]}")

    print("\n[+] 下一步: 使用 login_hunter.py 对存活目标进行登录框发现")
    print(f"    python scripts/login_hunter.py -f {os.path.join(output_dir, 'subs_alive.txt')} -o logins/ --fingerprint")


if __name__ == "__main__":
    main()
