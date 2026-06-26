#!/usr/bin/env python3
"""
Edu-SRC-Hunter Phase 5: SRC漏洞报告自动生成 (Report)
功能：从攻击结果JSON自动生成符合SRC提交标准的完整报告
用法：
  python report_generator.py -i attack_results/successes.json -o reports/
  python report_generator.py -i attack_results/successes.json -o reports/ --single 0
  python report_generator.py -i attack_results/successes.json -o reports/ --cvss --format md
"""

import argparse
import os
import sys
import json
import re
from datetime import datetime

# ============================================================
# 报告模板
# ============================================================

REPORT_TEMPLATE_MD = """# {title}

## 一、漏洞信息

| 项目 | 内容 |
|------|------|
| **漏洞类型** | {vuln_type} |
| **危害等级** | {severity} |
| **CVSS评分** | {cvss_score} ({cvss_vector}) |
| **发现时间** | {discover_time} |
| **目标URL** | {target_url} |
| **登录URL** | {login_url} |

---

## 二、漏洞描述

{description}

---

## 三、影响评估

### 3.1 直接影响

{impact_direct}

### 3.2 进一步风险

{impact_further}

### 3.3 CVSS v3.1 详情

| 指标 | 值 |
|------|-----|
| 攻击向量 (AV) | Network |
| 攻击复杂度 (AC) | Low |
| 权限要求 (PR) | None |
| 用户交互 (UI) | None |
| 影响范围 (S) | Unchanged |
| 机密性影响 (C) | High |
| 完整性影响 (I) | High |
| 可用性影响 (A) | High |

---

## 四、复现步骤

### Step 1: 访问目标系统登录页面

```
GET {target_url}
User-Agent: Mozilla/5.0 ...
```

预期: 返回登录页面, 状态码 **200 OK**

### Step 2: 使用默认/弱口令凭据提交登录请求

```
POST {login_url}
Host: {host_header}
Content-Type: application/x-www-form-urlencoded

{username_field}={username}&{password_field}={password}
```

### Step 3: 服务端返回登录成功响应

```
HTTP/1.1 {status_code} {status_text}{location_line}{cookie_line}
```

响应体特征:
```
{response_preview}
```

### Step 4: 使用返回的Cookie访问管理后台

```
GET {final_url}
Cookie: {cookies_str}
```

预期: 进入管理后台, 显示管理员界面

---

## 五、修复建议

### 紧急措施（立即执行）

{fix_emergency}

### 短期加固（一周内完成）

{fix_shortterm}

### 长期规划（一个月内完成）

{fix_longterm}

---

## 六、附录

### 附件清单

- [ ] 登录请求完整HTTP包 (`evidence/{evidence_prefix}_request.txt`)
- [ ] 登录成功响应包 (`evidence/{evidence_prefix}_response.txt`)
- [ ] 管理员后台界面截图 (**需手动补充**)

### 测试环境信息

| 项目 | 值 |
|------|-----|
| 测试者 | 安全研究人员 |
| 测试工具 | Edu-SRC-Hunter v1.0 |
| 测试方式 | 弱口令枚举 |
| 样本数量 | 仅验证登录成功, 未进行任何数据操作 |

---

> **声明**: 本报告仅用于授权的安全测试和漏洞赏金/SRC提交。
> 所有测试活动在获得明确授权的前提下进行，严格遵守相关法律法规。

*报告由 Edu-SRC-Hunter 自动生成于 {report_time}*
"""


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <title>{title}</title>
    <style>
        body {{ font-family: "Microsoft YaHei", sans-serif; max-width: 900px; margin: 40px auto; padding: 20px; line-height: 1.6; }}
        h1 {{ color: #c00; border-bottom: 2px solid #c00; padding-bottom: 10px; }}
        h2 {{ color: #333; border-left: 4px solid #007bff; padding-left: 10px; margin-top: 30px; }}
        table {{ border-collapse: collapse; width: 100%; margin: 15px 0; }}
        th, td {{ border: 1px solid #ddd; padding: 10px; text-align: left; }}
        th {{ background-color: #f5f5f5; font-weight: bold; }}
        .severity-high {{ color: #c00; font-weight: bold; }}
        .severity-medium {{ color: #f80; font-weight: bold; }}
        .code-block {{ background-color: #f4f4f4; padding: 15px; border-radius: 5px; overflow-x: auto; font-family: Consolas, monospace; font-size: 13px; }}
        .note {{ background-color: #fff3cd; border-left: 4px solid #ffc107; padding: 10px; margin: 10px 0; }}
    </style>
</head>
<body>
    <h1>{title}</h1>
    {html_body}
</body>
</html>
"""


# ============================================================
# 核心函数
# ============================================================


def load_successes(json_path):
    """加载攻击结果JSON"""
    if not os.path.exists(json_path):
        print(f"[!] 结果文件不存在: {json_path}")
        return []

    with open(json_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    if isinstance(data, list):
        return data
    elif isinstance(data, dict) and "targets" in data:
        return data["targets"]
    else:
        return []


def generate_report(entry, index=0):
    """为单个成功条目生成报告内容"""
    target_url = entry.get("target", "N/A")
    login_url = entry.get("url", target_url)
    username = entry.get("username", "N/A")
    password = entry.get("password", "(空)")
    timestamp = entry.get("timestamp", datetime.now().isoformat())
    mode = entry.get("mode", "unknown")
    evidence = entry.get("evidence", {})

    # 从URL提取域名作为标题前缀
    domain_match = re.search(r'://([^/:]+)', target_url)
    host = domain_match.group(1) if domain_match else "未知目标"
    # 清理域名用于文件名
    safe_host = re.sub(r'[^\w\.-]', '_', host)

    title = f"{safe_host}系统存在弱口令导致任意管理员登录"

    vuln_type = "弱口令 / 默认凭证 (Weak Password / Default Credentials)"
    severity = "高危 (High)"
    cvss_score = "9.8"
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

    discover_time = timestamp[:19].replace("T", " ")
    report_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    description = (
        f"目标系统({host})的登录接口存在弱口令/默认凭证漏洞。"
        f"攻击者可使用用户名「{username}」与密码「{password}」直接登录系统管理后台,"
        f"获取管理员权限。该漏洞通过{mode}模式被发现。"
    )

    impact_direct = f"""\
- 可使用管理员账号 `{username}` / `{password}` 直接登录系统后台
- 获取完整的后台管理权限(具体权限取决于系统角色配置)
- 若系统连接数据库,可能进一步获取数据库访问权
- 可能查看/导出敏感业务数据(学生/教职工/财务等)"""

    impact_further = f"""\
- 该管理员密码可能在其他系统中被复用(**密码复用攻击风险**)
- 管理员后台若提供文件上传功能,可上传WebShell获取服务器操作系统权限
- 以此服务器为跳板,进一步渗透内网其他资产
- 可能利用管理员权限创建后门账户,维持持久化访问"""

    status_code = evidence.get("status_code", "200")
    final_url = evidence.get("final_url", target_url)
    cookies = evidence.get("cookies", {})
    cookies_str = "; ".join([f"{k}={v}" for k, v in cookies.items()]) if cookies else "(无Cookie)"

    location_line = ""
    location_val = evidence.get("location", "")
    if location_val:
        location_line = f"\nLocation: {location_val}"

    cookie_header = evidence.get("set_cookie_header", "")
    cookie_line = ""
    if cookie_header:
        cookie_line = f"\nSet-Cookie: {cookie_header}"

    response_preview = evidence.get("response_preview", "(无预览数据)")
    success_keywords = evidence.get("success_keywords", [])

    fix_emergency = """\
1. **立即修改默认管理员密码** 为强密码(≥12位,包含大小写字母+数字+特殊字符)
2. **检查系统操作日志**, 确认是否有异常登录记录或未授权访问痕迹
3. **临时关闭外部访问**(如适用), 直至完成安全加固"""

    fix_shortterm = """\
1. **强制所有用户首次登录时修改默认密码**
2. **实施密码复杂度策略**:
   - 最小长度: ≥8位(推荐≥12位)
   - 必须包含: 大写字母 + 小写字母 + 数字 + 特殊字符
   - 禁止使用常见弱口令/连续字符/重复字符
3. **启用登录失败锁定机制**: 连续5次失败锁定账户≥30分钟
4. **启用登录告警**: 异地登录/非常规时间登录触发实时告警通知"""

    fix_longterm = """\
1. **集成多因素认证(MFA/2FA)**, 尤其对所有管理员账户强制启用
2. **部署统一身份认证(CAS/LDAP)**, 避免各子系统独立维护认证体系
3. **建立定期基线检查机制**: 每季度执行一次弱口令扫描和安全审计
4. **实施账号生命周期管理**: 入职开通 → 定期审查 → 离职即时回收
5. **部署Web应用防火墙(WAF)** 对登录接口实施暴力破解防护"""

    evidence_prefix = f"{index:02d}_{safe_host}"
    host_header = host

    # 字段名推断
    username_field = "username"
    password_field = "password"

    # 填充模板
    report_md = REPORT_TEMPLATE_MD.format(
        title=title,
        vuln_type=vuln_type,
        severity=severity,
        cvss_score=cvss_score,
        cvss_vector=cvss_vector,
        discover_time=discover_time,
        target_url=target_url,
        login_url=login_url,
        description=description,
        impact_direct=impact_direct,
        impact_further=impact_further,
        host_header=host_header,
        username=username,
        password=password,
        username_field=username_field,
        password_field=password_field,
        status_code=status_code,
        status_text="OK" if str(status_code).startswith("2") or str(status_code).startswith("3") else "Found",
        location_line=location_line,
        cookie_line=cookie_line,
        response_preview=response_preview[:500],
        final_url=final_url,
        cookies_str=cookies_str,
        fix_emergency=fix_emergency,
        fix_shortterm=fix_shortterm,
        fix_longterm=fix_longterm,
        evidence_prefix=evidence_prefix,
        report_time=report_time,
    )

    return {
        "title": title,
        "domain": host,
        "markdown": report_md,
        "index": index,
        "entry": entry,
    }


def save_reports(reports, output_dir, format_type="md"):
    """保存生成的报告"""
    os.makedirs(output_dir, exist_ok=True)

    saved_files = []

    # 保存每个单独的报告
    for rpt in reports:
        idx = rpt["index"]

        if format_type == "md":
            filename = f"report_single_{idx:02d}.md"
            content = rpt["markdown"]
        else:
            filename = f"report_single_{idx:02d}.html"
            content = HTML_TEMPLATE.format(
                title=rpt["title"],
                html_body=rpt["markdown"].replace("\n", "<br>\n").replace("**", "<strong>").replace("**", "</strong>")
            )

        filepath = os.path.join(output_dir, filename)
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(content)

        saved_files.append(filepath)
        print(f"  [+] 已保存: {filepath}")

    # 保存合并报告
    if len(reports) > 1:
        combined_content = "# SRC漏洞报告合集\n\n"
        combined_content += f"> 生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
        combined_content += f"> 漏洞总数: {len(reports)}\n\n---\n\n"

        for rpt in reports:
            combined_content += rpt["markdown"] + "\n\n---\n\n"

        combined_path = os.path.join(output_dir, "report_full.md")
        with open(combined_path, "w", encoding="utf-8") as f:
            f.write(combined_content)

        saved_files.append(combined_path)
        print(f"  [+] 合并报告: {combined_path}")

    # 生成提交检查清单
    checklist = generate_checklist(reports)
    checklist_path = os.path.join(output_dir, "submission_checklist.md")
    with open(checklist_path, "w", encoding="utf-8") as f:
        f.write(checklist)
    saved_files.append(checklist_path)
    print(f"  [+] 提交清单: {checklist_path}")

    return saved_files


def generate_checklist(reports):
    """生成提交前检查清单"""
    lines = [
        "# SRC报告提交前检查清单\n",
        f"> 生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n",
        "---\n",
        "\n## 报告基本信息\n",
    ]

    for i, rpt in enumerate(reports, 1):
        entry = rpt["entry"]
        lines.extend([
            f"\n### 漏洞 #{i}: {rpt['title']}\n",
            "| 检查项 | 状态 | 说明 |",
            "|--------|------|------|",
            "| 标题是否精确到endpoint+漏洞类型 | [ ] | |",
            "| 复现步骤每步都可执行 | [ ] | |",
            "| HTTP请求包已附 | [ ] | `evidence/`目录下 |",
            "| HTTP响应包已附 | [ ] | `evidence/`目录下 |",
            "| 后台截图已补充 | [ ] | **需手动添加** |",
            "| 影响评估真实不夸大 | [ ] | |",
            "| 修复建议可行 | [ ] | |",
            "| PII信息已脱敏 | [ ] | 手机号/邮箱/身份证等 |",
            "| CVSS评分合理 | [ ] | 当前: 9.8 (Critical) |",
        ])

    lines.extend([
        "\n---\n",
        "\n## 提交注意事项\n",
        "- [ ] 通读全文确认无误后再提交\n",
        "- [ ] 如被打回,根据审核意见及时补充材料\n",
        "- [ ] 保持专业态度,不吹嘘不讨价还价\n",
        "- [ ] 提交后等待审核(通常1-3个工作日)\n",
        "\n---\n",
        f"\n*由 Edu-SRC-Hunter 自动生成*\n",
    ])

    return "\n".join(lines)


# ============================================================
# 主流程
# ============================================================


def main():
    parser = argparse.ArgumentParser(
        description="Edu-SRC-Hunter Phase 5: SRC漏洞报告自动生成",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  python report_generator.py -i attack_results/successes.json -o reports/
  python report_generator.py -i attack_results/successes.json -o reports/ --single 0
  python report_generator.py -i attack_results/successes.json -o reports/ --cvss --format md
        """,
    )

    parser.add_argument("-i", "--input", required=True, help="Phase4输出的successes.json路径")
    parser.add_argument("-o", "--output", default="./reports/", help="输出目录 (默认: ./reports/)")
    parser.add_argument("--single", type=int, default=None, help="只生成第N个漏洞的报告(从0开始)")
    parser.add_argument("--cvss", action="store_true", help="包含CVSS详细计算")
    parser.add_argument("--format", choices=["md", "html"], default="md", help="输出格式")
    parser.add_argument("--lang", choices=["cn", "en"], default="cn", help="报告语言")

    args = parser.parse_args()

    print("=" * 60)
    print("  Edu-SRC-Hunter Phase 5: SRC报告自动生成 (Report)")
    print("=" * 60)
    print(f"  输入文件 : {args.input}")
    print(f"  输出目录 : {args.output}")
    print(f"  输出格式 : {args.format.upper()}")
    print("=" * 60)

    # 加载结果
    successes = load_successes(args.input)

    if not successes:
        print("\n[!] 未找到有效的攻击结果!")
        print("    请先运行 weakpass_attacker.py 并确保有成功的登录记录")
        sys.exit(1)

    print(f"\n[*] 加载了 {len(successes)} 条成功记录")

    # 过滤单条
    if args.single is not None:
        if args.single < len(successes):
            successes = [successes[args.single]]
            print(f"[*] 仅处理第 {args.single} 条记录")
        else:
            print(f"[!] 索引超出范围: 共 {len(successes)} 条, 请求第 {args.single} 条")
            sys.exit(1)

    # 生成报告
    print(f"\n[*] 正在生成报告...")
    reports = []
    for i, entry in enumerate(successes):
        rpt = generate_report(entry, index=i)
        reports.append(rpt)
        print(f"  [{i+1}/{len(successes)}] {rpt['title']}")

    # 保存
    saved_files = save_reports(reports, args.output, args.format)

    print(f"\n{'='*60}")
    print(f"  报告生成完成! 共 {len(saved_files)} 个文件")
    print(f"{'='*60}")
    for f in saved_files:
        print(f"  -> {os.path.abspath(f)}")

    print(f"\n[★] 下一步:")
    print(f"  1. 打开报告文件, 补充后台截图(必须!)")
    print(f"  2. 通读报告确认复现步骤准确无误")
    print(f"  3. 在SRC平台提交报告")


if __name__ == "__main__":
    main()
