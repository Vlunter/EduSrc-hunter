#!/usr/bin/env python3
"""
Edu-SRC-Hunter Phase 3: 登录框发现与指纹识别 (Enum)
功能：批量检测登录页 + 自动指纹识别 + 优先级排序 + 目标矩阵输出
用法：
  python login_hunter.py -f subs_alive.txt -o logins/
  python login_hunter.py -f subs_alive.txt -o logins/ --fingerprint --format json
  python login_hunter.py -f subs_alive.txt -o logins/ --paths admin,login,cas
"""

import argparse
import os
import sys
import time
import json
import re
import urllib3
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

urllib3.disable_warnings()

try:
    import requests
except ImportError:
    print("[!] 缺少requests库, 请执行: pip install requests")
    sys.exit(1)

# ============================================================
# 配置区域 — 登录路径字典(按优先级排序)
# ============================================================

# P0级: 极高价值(默认弱口令+高危漏洞双杀)
PATHS_P0 = [
    # Tomcat/JBoss中间件
    "/manager/html",
    "/manager",
    "/manager/status",
    "/jmx-console/",
    "/admin-console/",
    "/invoker/JMXInvokerServlet",
    # OA系统
    "/seeyon/login",
    "/seeyon/main/login",
    "/weaver/login.jsp",
    "/weaver/login",
    "/general/",
    "/general/system/login/",
    "/isqlplus/",  # Oracle iSQL*Plus
    # 数据库管理
    "/phpMyAdmin/",
    "/phpmyadmin/",
    "/pma/",
    # Java监控
    "/druid/index.html",
    "/druid/login.html",
    "/druid/index",
    "/actuator",
    "/actuator/env",
    "/actuator/heapdump",
    "/nacos/",
    "/swagger-ui.html",
    "/swagger-ui/index.html",
    "/v2/api-docs",
    "/swagger-resources",
]

# P1级: 高价值(常见登录入口)
PATHS_P1 = [
    "/",  # 根路径可能就是登录页
    "/login",
    "/admin",
    "/admin/login",
    "/admin/index",
    "/manage",
    "/system",
    "/console",
    "/backend",
    "/user/login",
    "/passport/login",
    "/auth/login",
    "/cas/login",           # CAS统一认证
    "/sso/login",           # SSO单点登录
    "/api/login",
    "/api/v1/login",
    "/api/auth/login",
    "/console/login",
    "/portal/login",
    "/uc/login",             # 用户中心
    # 教务系统特有
    "/jwglxt/",
    "/jwweb/",
    "/xk/",
    "/xkxt/",
    "/zkzh/",
    # 邮件系统
    "/coremail/",
    "/coremail/index.jsp",
]

# P2级: 一般价值
PATHS_P2 = [
    "/wp-login.php",
    "/xmlrpc.php",
    "/wp-admin/",
    "/administrator/",
    "/manage.do",
    "/index.php/admin",
    "/home/login",
    "/member/login",
    "/user/signin",
    "/account/login",
    "/signin",
    "/signup",
    "/register",
    "/logon",
    "/logon.do",
]

# 合并所有路径(完整扫描时使用)
ALL_PATHS = PATHS_P0 + PATHS_P1 + PATHS_P2

# ============================================================
# 指纹识别规则库
# ============================================================

FINGERPRINT_RULES = [
    # Tomcat
    {
        "name": "Apache Tomcat",
        "priority": "P0",
        "weak_pass_rate": "极高",
        "indicators": ["apache tomcat", "tomcat", "manager app", "manager interface"],
        "headers": {"server": r"(?i)tomcat.*"},
        "default_creds": [("tomcat", "tomcat"), ("tomcat", "admin"), ("tomcat", "s3cret"), ("admin", "admin")],
    },
    # JBoss
    {
        "name": "JBoss AS",
        "priority": "P0",
        "weak_pass_rate": "高",
        "indicators": ["jboss as", "jboss management", "jmx-console"],
        "headers": {"server": r"(?i)jboss.*"},
        "default_creds": [("admin", "admin"), ("manager", "manager")],
    },
    # 致远OA
    {
        "name": "致远OA (Seeyon)",
        "priority": "P0",
        "weak_pass_rate": "极高",
        "indicators": ["seeyon", "致远", "用友致远", "a8-v5", "a8-v6", "a8-v7", "a8-v8"],
        "default_creds": [("admin", ""), ("admin", "dse6BS34Ta"), ("admin", "Abe1@3456")],
    },
    # 泛微OA
    {
        "name": "泛微OA (Weaver)",
        "priority": "P0",
        "weak_pass_rate": "高",
        "indicators": ["weaver", "泛微", "e-cology", "ecology", "e8"],
        "default_creds": [("sysadmin", "1"), ("sa", "1"), ("administrator", "")],
    },
    # 通达OA
    {
        "name": "通达OA (Tongda)",
        "priority": "P0",
        "weak_pass_rate": "极高",
        "indicators": ["tongda", "通达", "myoa", "general/system/login"],
        "default_creds": [("admin", ""), ("admin", "123456")],
    },
    # phpMyAdmin
    {
        "name": "phpMyAdmin",
        "priority": "P0",
        "weak_pass_rate": "极高",
        "indicators": ["phpmyadmin", "pma", "phpmy admin", "mysql manager", "运行环境"],
        "default_creds": [("root", "")],
    },
    # Druid监控
    {
        "name": "Alibaba Druid",
        "priority": "P0",
        "weak_pass_rate": "高",
        "indicators": ["druid index", "druid stat", "数据源", "spring监控"],
        "default_creds": [("", "")],  # 通常无鉴权
    },
    # Swagger UI
    {
        "name": "Swagger UI",
        "priority": "P1",
        "weak_pass_rate": "中",
        "indicators": ["swagger ui", "api documentation", "openapi"],
        "default_creds": [],
    },
    # Spring Boot Actuator
    {
        "name": "Spring Boot Actuator",
        "priority": "P0",
        "weak_pass_rate": "高",
        "indicators": ["actuator", "heapdump", "env", "mappings", "beans", "configprops"],
        "default_creds": [],
    },
    # Nacos
    {
        "name": "Nacos",
        "priority": "P0",
        "weak_pass_rate": "高",
        "indicators": ["nacos", "配置管理", "服务管理", "nacos console"],
        "default_creds": [("nacos", "nacos")],
    },
    # 正方教务
    {
        "name": "正方教务系统",
        "priority": "P0",
        "weak_pass_rate": "极高",
        "indicators": ["正方", "jwweb", "jwglxt", "教务管理", "教学管理"],
        "default_creds": [("admin", ""), ("admin", "000000"), ("admin", "111111")],
    },
    # Coremail邮件
    {
        "name": "Coremail邮件系统",
        "priority": "P1",
        "weak_pass_rate": "高",
        "indicators": ["coremail", "邮件系统", "coremail登录"],
        "default_creds": [("admin", ""), ("coremail", "coremail")],
    },
    # WordPress
    {
        "name": "WordPress",
        "priority": "P2",
        "weak_pass_rate": "中",
        "indicators": ["wordpress", "wp-content", "wp-includes", "wp-login"],
        "default_creds": [("admin", "admin")],
    },
    # CAS统一认证
    {
        "name": "Apereo CAS",
        "priority": "P1",
        "weak_pass_rate": "高",
        "indicators": ["cas", "central authentication service", "apereo cas", "single sign on"],
        "default_creds": [("casuser", "Mellon"), ("admin", "admin")],
    },
    # 深信服VPN
    {
        "name": "深信服SSL VPN",
        "priority": "P1",
        "weak_pass_rate": "高",
        "indicators": ["深信服", "ssl vpn", "sangfor", "vdi"],
        "default_creds": [("admin", "admin"), ("admin", "sangfor")],
    },
    # 用友NC/U8
    {
        "name": "用友NC/U8",
        "priority": "P0",
        "weak_pass_rate": "高",
        "indicators": ["用友", "ufida", "nccloud", "yonyou", "u8"],
        "default_creds": [("admin", ""), ("demo", "demouser")],
    },
    # 金蝶
    {
        "name": "金蝶ERP",
        "priority": "P0",
        "weak_pass_rate": "高",
        "indicators": ["金蝶", "kingdee", "eas", "k3cloud"],
        "default_creds": [("administrator", ""), ("demo", "888888")],
    },
    # Redis未授权
    {
        "name": "Redis未授权访问",
        "priority": "P0",
        "weak_pass_rate": "极高",
        "indicators": ["redis_version", "redis_mode", "redis_git_sha1"],
        "default_creds": [("", "")],  # 无需密码
    },
]

# 登录页面特征关键词
LOGIN_INDICATORS = [
    "password", "username", "passwd", "pwd",
    "登录", "登陆", "Login", "login", "Sign in", "sign in",
    'type="password"', 'type=\'password\'',
    "input name", 'name="password"', "name='password'",
    "form action", "验证码", "captcha", "code", "verifycode",
    "用户名", "密码", "账号", "帐号", "请输入",
    "remember me", "自动登录", "忘记密码", "找回密码",
]

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
}

# ============================================================
# 核心函数
# ============================================================


def extract_title(html):
    """从HTML提取title"""
    match = re.search(r"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
    if match:
        return match.group(1).strip()[:100]
    return ""


def check_login_page(target_url, timeout=10):
    """检查单个URL是否为登录页"""
    try:
        r = requests.get(
            target_url,
            headers=HEADERS,
            timeout=timeout,
            allow_redirects=True,
            verify=False,
        )

        if r.status_code != 200:
            return None

        content_lower = r.text.lower()
        content_len = len(r.text)

        # 计算特征命中数
        hits = sum(1 for ind in LOGIN_INDICATORS if ind.lower() in content_lower)

        if hits < 2:  # 至少命中2个特征才认为是登录页
            return None

        result = {
            "url": target_url,
            "status_code": r.status_code,
            "size": content_len,
            "hits": hits,
            "title": extract_title(r.text),
            "final_url": r.url,
            "server": r.headers.get("Server", ""),
            "powered_by": r.headers.get("X-Powered-By", ""),
            "set_cookie": "; ".join(r.cookies.keys()) if r.cookies else "",
        }

        return result

    except Exception:
        return None


def identify_fingerprint(result):
    """对登录页进行指纹识别"""
    url = result.get("final_url", "")
    title = result.get("title", "").lower()
    server = result.get("server", "").lower()
    powered_by = result.get("powered_by", "").lower()

    matches = []

    for rule in FINGERPRINT_RULES:
        score = 0

        # 检查标题
        for ind in rule["indicators"]:
            if ind.lower() in title or ind.lower() in url.lower():
                score += 2

        # 检查Server头
        if "headers" in rule and "server" in rule["headers"]:
            pattern = rule["headers"]["server"]
            if re.search(pattern, server):
                score += 3

        if score >= 2:
            matches.append({
                "system": rule["name"],
                "priority": rule["priority"],
                "weak_pass_rate": rule["weak_pass_rate"],
                "confidence": min(score, 5),  # 置信度1-5
                "default_creds": rule.get("default_creds", []),
            })

    # 按置信度排序
    matches.sort(key=lambda x: x["confidence"], reverse=True)

    return matches[0] if matches else None


def scan_target(domain, paths=None, timeout=10):
    """扫描单个目标的所有路径"""
    results = []
    base_url = domain if domain.startswith("http") else f"http://{domain}"

    scan_paths = paths or ALL_PATHS

    for path in scan_paths:
        url = f"{base_url}{path}"
        try:
            r = requests.get(
                url,
                headers=HEADERS,
                timeout=timeout,
                allow_redirects=True,
                verify=False,
            )
            if r.status_code == 200:
                content_lower = r.text.lower()
                hits = sum(1 for ind in LOGIN_INDICATORS if ind.lower() in content_lower)
                if hits >= 2:
                    result = {
                        "url": url,
                        "status_code": r.status_code,
                        "size": len(r.text),
                        "hits": hits,
                        "title": extract_title(r.text),
                        "final_url": r.url,
                        "server": r.headers.get("Server", ""),
                        "powered_by": r.headers.get("X-Powered-By", ""),
                    }
                    results.append(result)
        except Exception:
            continue

    return results


def process_targets(targets_file, output_dir, do_fingerprint=False, custom_paths=None, threads=10):
    """处理目标文件"""
    # 加载目标
    targets = []
    with open(targets_file, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                targets.append(line)

    print(f"[*] 加载 {len(targets)} 个目标")

    # 解析自定义路径
    paths = None
    if custom_paths:
        paths = ["/" + p.strip().lstrip("/") for p in custom_paths.split(",")]
        print(f"[*] 使用自定义路径: {paths}")

    all_logins = []
    total = len(targets)

    print(f"\n[*] 开始批量扫描 ({threads} 并发)...")

    with ThreadPoolExecutor(max_workers=threads) as executor:
        future_to_target = {executor.submit(scan_target, t, paths): t for t in targets}

        done_count = 0
        for future in as_completed(future_to_target):
            target = future_to_target[future]
            done_count += 1
            try:
                results = future.result()
                if results:
                    all_logins.extend(results)

                    # 指纹识别
                    if do_fingerprint:
                        for r in results:
                            fp = identify_fingerprint(r)
                            r["fingerprint"] = fp

                    for r in results:
                        print(f"  [+] [{done_count}/{total}] {r['url']} | "
                              f"{r['hits']}hits | {r['title'][:40]}")
                else:
                    if done_count % 20 == 0 or done_count == total:
                        print(f"  ... 已扫描 {done_count}/{total}")
            except Exception as e:
                pass

    # 去重(按final_url)
    seen_urls = set()
    unique_logins = []
    for item in all_logins:
        key = item.get("final_url", item["url"])
        if key not in seen_urls:
            seen_urls.add(key)
            unique_logins.append(item)

    print(f"\n[+] 扫描完成: 发现 {len(unique_logins)} 个登录页(去重后)")

    return unique_logins


def save_results(logins, output_dir, format_type="txt"):
    """保存结果并分类"""
    os.makedirs(output_dir, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    # 全部结果
    all_path = os.path.join(output_dir, "logins_found.txt")

    # P0/P1/P2 分类
    p0_path = os.path.join(output_dir, "logins_p0.txt")
    p1_path = os.path.join(output_dir, "logins_p1.txt")
    p2_path = os.path.join(output_dir, "logins_p2.txt")

    # JSON详细报告
    json_path = os.path.join(output_dir, "fingerprint_report.json")

    # CSV矩阵
    csv_path = os.path.join(output_dir, "target_matrix.csv")

    # 写入全部结果
    with open(all_path, "w", encoding="utf-8") as f:
        for item in logins:
            fp_info = ""
            if item.get("fingerprint"):
                fp = item["fingerprint"]
                fp_info = f" | [{fp['priority']}] {fp['system']}"
            f.write(f"[{item['hits']}hits]{fp_info} {item['url']}\n")

    # 分类写入
    p0_list, p1_list, p2_list = [], [], []
    for item in logins:
        fp = item.get("fingerprint")
        priority = fp["priority"] if fp else "P2"
        if priority == "P0":
            p0_list.append(item)
        elif priority == "P1":
            p1_list.append(item)
        else:
            p2_list.append(item)

    for path, items in [(p0_path, p0_list), (p1_path, p1_list), (p2_path, p2_list)]:
        with open(path, "w", encoding="utf-8") as f:
            for item in items:
                f.write(item["url"] + "\n")

    # JSON报告
    report_data = {
        "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "total_found": len(logins),
        "p0_count": len(p0_list),
        "p1_count": len(p1_list),
        "p2_count": len(p2_list),
        "targets": logins,
    }
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report_data, f, ensure_ascii=False, indent=2)

    # CSV矩阵
    with open(csv_path, "w", encoding="utf-8-sig") as f:
        f.write("URL,状态码,大小,特征命中,Title,服务器,框架,优先级,弱口令率,推荐凭据\n")
        for item in logins:
            fp = item.get("fingerprint")
            system = fp["system"] if fp else "未知"
            priority = fp["priority"] if fp else "P2"
            rate = fp["weak_pass_rate"] if fp else "-"
            creds = str(fp.get("default_creds", [])) if fp else "-"
            f.write(f'"{item["url"]}",{item["status_code"]},{item["size"]},'
                     f'{item["hits"]},"{item["title"]}",'
                     f'"{item["server"]}","{system}",{priority},{rate},"{creds}"\n')

    # 输出摘要
    print(f"\n[+] 结果已保存至: {os.path.abspath(output_dir)}")
    print(f"    全部登录页 : {all_path} ({len(logins)} 个)")
    print(f"    P0 高价值  : {p0_path} ({len(p0_list)} 个)")
    print(f"    P1 中价值  : {p1_path} ({len(p1_list)} 个)")
    print(f"    P2 低价值  : {p2_path} ({len(p2_list)} 个)")
    print(f"    JSON报告   : {json_path}")
    print(f"    CSV矩阵    : {csv_path}")

    if p0_list:
        print(f"\n{'='*60}")
        print(f"  ★ P0 高价值目标列表 (优先攻击这些)")
        print(f"{'='*60}")
        for i, item in enumerate(p0_list[:15], 1):  # 最多显示前15个
            fp = item.get("fingerprint")
            sys_name = fp["system"] if fp else "未知"
            creds = fp.get("default_creds", []) if fp else []
            creds_str = ", ".join([f"{u}/{p}" for u, p in creds[:2]]) if creds else "-"

            print(f"  {i:2d}. [{sys_name}] {item['url']}")
            print(f"      推荐凭据: {creds_str}")
            print(f"      弱口令率: {fp['weak_pass_rate'] if fp else '-'}")


# ============================================================
# 主流程
# ============================================================


def main():
    parser = argparse.ArgumentParser(
        description="Edu-SRC-Hunter Phase 3: 登录框发现与指纹识别",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  python login_hunter.py -f subs_alive.txt -o logins/
  python login_hunter.py -f subs_alive.txt -o logins/ --fingerprint
  python login_hunter.py -f subs_alive.txt -o logins/ --paths admin,login,cas
  python login_hunter.py -f subs_alive.txt -o logins/ -t 20 --format json
        """,
    )

    parser.add_argument("-f", "--file", required=True, help="目标文件(每行一个域名)")
    parser.add_argument("-o", "--output", default="./logins/", help="输出目录 (默认: ./logins/)")
    parser.add_argument("--fingerprint", action="store_true", help="启用指纹识别")
    parser.add_argument("--paths", default=None, help="自定义扫描路径(逗号分隔,如: admin,login,cas)")
    parser.add_argument("--format", choices=["txt", "json"], default="txt", help="输出格式")
    parser.add_argument("-t", "--threads", type=int, default=10, help="并发线程数 (默认: 10)")
    parser.add_argument("--timeout", type=int, default=10, help="请求超时秒数 (默认: 10)")

    args = parser.parse_args()

    print("=" * 60)
    print("  Edu-SRC-Hunter Phase 3: 登录框发现与指纹识别 (Enum)")
    print("=" * 60)
    print(f"  目标文件 : {args.file}")
    print(f"  输出目录 : {args.output}")
    print(f"  指纹识别 : {'是' if args.fingerprint else '否'}")
    print(f"  开始时间 : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 60)

    start_time = time.time()

    logins = process_targets(
        targets_file=args.file,
        output_dir=args.output,
        do_fingerprint=args.fingerprint,
        custom_paths=args.paths,
        threads=args.threads,
    )

    save_results(logins, args.output, args.format)

    elapsed = time.time() - start_time

    print("\n" + "=" * 60)
    print("  扫描摘要")
    print("=" * 60)
    print(f"  发现登录页 : {len(logins)} 个")
    print(f"  耗时       : {elapsed:.1f} 秒")

    print("\n[+] 下一步: 使用 weakpass_attacker.py 进行弱口令攻击")
    print(f"    python scripts/weakpass_attacker.py -f {os.path.join(args.output, 'logins_p0.txt')} -o attacks/ --mode quick")


if __name__ == "__main__":
    main()
