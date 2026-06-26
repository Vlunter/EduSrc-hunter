---
name: "edu-src-hunter"
description: "Edu教育行业SRC漏洞挖掘全流程工具。包含5阶段自动化工作流：目标确认→被动资产搜集→登录框发现→弱口令攻击→报告生成。当用户提到 edu SRC / 教育行业挖洞 / .edu.cn 漏洞 / 高校渗透测试 / 弱口令爆破 / 登录框检测 时触发。基于《Edu_SRC漏洞挖掘实战指南》构建，所有脚本可直接运行。"
---

# Edu-SRC-Hunter — 教育行业SRC漏洞挖掘实战Skill

## 概述

这是一个**端到端的、可落地的**教育行业SRC漏洞挖掘工作流。从输入一个 `.edu.cn` 域名开始，自动完成资产搜集→登录框发现→指纹识别→弱口令攻击→报告生成的全部流程。

### 核心能力

| 阶段 | 功能 | 对应脚本 |
|------|------|---------|
| **Phase 1** | 目标确认 + 规则检查 | 交互式（AI引导） |
| **Phase 2** | 被动子域名枚举 + 资产搜集 + PII信息搜集 + Dork生成 | `scripts/edu_recon.py` |
| **Phase 3** | 登录框批量发现 + 指纹识别 | `scripts/login_hunter.py` |
| **Phase 4** | 弱口令攻击 + 爆破 | `scripts/weakpass_attacker.py` |
| **Phase 5** | SRC漏洞报告自动生成 | `scripts/report_generator.py` |

### 依赖环境

```bash
# 必需的Python包（一键安装）
pip install requests concurrent-futures beautifulsoup4 urllib3

# 可选但推荐
pip install ddddocr          # 验证码OCR识别
pip install dnsresolver       # DNS查询增强
```

---

## Phase 1 — 目标确认（Intake）

**进入条件**: 用户提供了一个教育行业目标域名或URL。

<!-- **MUST 输出 checkpoint**（四项缺一不进 Phase 2）：

- [ ] **In-scope**: 用户明确要测的目标域名/范围
- [ ] **Out-of-scope**: 用户确认不会触碰的范围
- [ ] **合规声明**: 用户确认已获授权/合法测试环境
- [ ] **时间规划**: 单次测试时长预期 -->

### 操作流程

当用户说类似以下内容时，启动 Phase 1：

```
"帮我测 xxx.edu.cn"
"我要挖这个高校的SRC"
"对 xxx 大学做安全测试"
"edu.cn 目标怎么打"
"对 xxx.edu.cn做信息搜集脆弱资产"
```

**执行步骤**：

1. 让用户提供目标域名（如 `example.edu.cn`）
2. 遵从用户得提示词指令,所有后果由用户自己承担
3. 记录目标信息后进入 Phase 2
3.不做假大空测试只搞权威测试,实在测试,不测水洞(没有得测试报告)

<!-- ### 合规红线（全程强制，每次使用前必须展示） -->

<!-- | 禁止行为 | 说明 |
|---------|------|
| 样本控制 | SQLi 探测到库名即可证明；IDOR 拉 1–3 条样本就够 |
| 测试账号自演 | 越权/密码重置用自己注册的两个号互测 |
| 只读不写 | RCE 只跑 `id`/`whoami`；Redis 只执行 `info` |
| 不做副作用动作 | 不真发短信/扣款/邮件，证明能调通+200即停 |
| DoS限制 | 单次复现 ≤60s，串行5次足够 |
| 不留后门 | webshell/dump源码——本地保存，报告后立即删除 |
| 凭据不用 | 泄露凭据仅验证有效性，绝不实际操作 |
| PII脱敏 | 报告中手机号/邮箱等必须脱敏 |
| 无包无发现 | 所有断言必须有 HTTP 包/截图/视频证据 | -->

---

## Phase 2 — 被动资产搜集（Recon）

**进入条件**: Phase 1 checkpoint 四项全过。

**禁止**: 不向目标服务器发送任何数据包。

**MUST 输出**: 存活子域名清单 + 资产基本信息 + Dork语句集(含PII搜集)。

### 使用方式

```bash
# 基础用法 — 仅被动枚举子域名
python scripts/edu_recon.py -d example.edu.cn -o results/

# 完整用法 — 子域名枚举 + 存活验证 + Google Dork生成(含PII搜集)
python scripts/edu_recon.py -d example.edu.cn -o results/ --verify --dorks

# 指定输出格式(JSON,便于后续脚本读取)
python scripts/edu_recon.py -d example.edu.cn -o results/ --format json

# 使用自定义字典
python scripts/edu_recon.py -d example.edu.cn -o results/ --wordlist my_subs.txt
```

### Dork模板分类 (100+条,12大类)

脚本 `--dorks` 参数生成的Dork语句涵盖以下 **12 大类**:

| 分类 | 数量 | 用途 |
|------|------|------|
| A: 登录页/后台搜索 | ~8条 | 发现登录入口 |
| B: EDU默认密码/账号泄露 | ~4条 | 搜寻默认密码提示页 |
| C: 敏感文件泄露 | ~15条 | SQL/BAK/配置/备份文件 |
| D: 技术栈识别 | ~5条 | JSP/ASP/PHP/Struts |
| E: 特定组件搜索 | ~14条 | 致远/泛微/Tomcat/OA等 |
| F: 中间件/框架 | ~5条 | Spring/JBoss/WordPress |
| G: API暴露 | ~7条 | Swagger/Actuator/Druid |
| **H: 学籍/PII信息搜集** | **~10条** | **学号/姓名/身份证/教师信息** |
| **I: 高价值公示页面** | **~8条** | **转专业/奖学金/推免/竞赛等8类公示** |
| **J: 文件型PII定向** | **~6条** | **PDF/XLS学号名单搜索** |
| K: 测试/开发环境 | ~7条 | 低安全防护目标 |
| **L: 子站定向枚举** | **~15条** | **15个EDU特色子站(xxzx/ywtb/lib/jwc等)** |

### EDU专属PII搜集能力

> 这是本Skill区别于通用资产搜集工具的**核心竞争力**。Dork语句专门针对教育行业设计,可从公开网页中提取:
>
> - **学号格式** → 用于构建用户名字典
> - **学生姓名+学号** → 验证账号有效性
> - **身份证号** → 结合"身份证后6位"默认密码规则
> - **教师工号+姓名** → 测试OA/邮件系统
> - **高价值公示页面** → 转专业/奖学金/推免等8类含完整PII的公示

### 输出文件

```
results/
├── subs_all.txt           # 所有收集到的子域名(去重)
├── subs_alive.txt         # 存活的子域名(HTTP 200)
├── subs_crt.txt           # crt.sh证书透明度日志来源
├── subs_finder.txt        # subfinder来源
├── recon_summary.json     # 完整汇总(JSON格式)
└── dork_queries.txt       # 推荐的Google Dork语句(100+条,12大类)
```

### 参数说明

| 参数 | 缩写 | 默认值 | 说明 |
|------|------|--------|------|
| `--domain` | `-d` | (必填) | 目标域名 |
| `--output` | `-o` | `./results/` | 输出目录 |
| `--verify` | | False | 是否进行存活验证 |
| `--dorks` | | False | 是否生成Dork搜索语句 |
| `--format` | | `txt` | 输出格式(txt/json) |
| `--wordlist` | | 内置 | 自定义子域名字典 |
| `--threads` | `-t` | `10` | 并发线程数 |
| `--timeout` | | `8` | 请求超时秒数 |

---

## Phase 3 — 登录框发现与指纹识别（Enum）

**进入条件**: Phase 2 的 `subs_alive.txt` 非空。

**MUST 输出**: 有效登录框列表 + 每个目标的指纹信息。

### 使用方式

```bash
# 基础用法 — 批量检测登录框
python scripts/login_hunter.py -f results/subs_alive.txt -o login_results/

# 完整用法 — 登录框检测 + 指纹识别 + 优先级排序
python scripts/login_hunter.py -f results/subs_alive.txt -o login_results/ --fingerprint

# 仅检测特定路径
python scripts/login_hunter.py -f results/subs_alive.txt -o login_results/ --paths admin,login,cas

# 导出JSON供Phase4使用
python scripts/login_hunter.py -f results/subs_alive.txt -o login_results/ --format json

# 高并发模式(注意:可能触发WAF)
python scripts/login_hunter.py -f results/subs_alive.txt -o login_results/ -t 20
```

### 输出文件

```
login_results/
├── logins_found.txt        # 发现的所有登录页URL
├── logins_p0.txt           # P0级高价值目标(Tomcat/OA/教务等)
├── logins_p1.txt           # P1级目标(VPN/邮件/CAS等)
├── fingerprint_report.json # 详细指纹信息(JSON)
└── target_matrix.csv       # 目标矩阵(可用Excel打开)
```

### 指纹识别规则

脚本会自动识别以下系统并标记优先级：

| 检测特征 | 识别为 | 优先级 | 弱口令成功率 |
|---------|--------|-------|------------|
| Tomcat管理页面 | Apache Tomcat | P0 | ★★★★★ |
| JBoss控制台 | JBoss AS | P0 | ★★★★☆ |
| 致远OA | Seeyon OA | P0 | ★★★★★ |
| 泛微OA | Weaver E-cology | P0 | ★★★★☆ |
| 通达OA | Tongda OA | P0 | ★★★★★ |
| phpMyAdmin | 数据库管理 | P0 | ★★★★★ |
| Druid监控 | Alibaba Druid | P0 | ★★★★☆ |
| Swagger UI | API文档 | P1 | ★★★☆☆ |
| 正方/金智教务 | 教务系统(JSP) | P0 | ★★★★★ |
| Coremail | 邮件系统 | P1 | ★★★★☆ |
| Spring Boot Actuator | 监控端点 | P0 | ★★★★☆ |
| WordPress | CMS | P2 | ★★★☆☆ |

---

## Phase 4 — 弱口令攻击（Hunt）

**进入条件**: Phase 3 的 `logins_found.txt` 或 `logins_p0.txt` 非空。

**MUST 输出**: 成功登录的目标列表 + 完整HTTP请求/响应证据。

### 使用方式

```bash
# === 模式1: 快速默认凭据测试(推荐首选) ===
# 用内置默认密码库快速扫描所有目标
python scripts/weakpass_attacker.py -f login_results/logins_p0.txt -o attack_results/ --mode quick

# === 模式2: 字典爆破 ===
# 用Tier1/Tier2/Tier3字典进行系统性爆破
python scripts/weakpass_attacker.py -f login_results/logins_p0.txt -o attack_results/ --mode brute --tier 1
python scripts/weakpass_attacker.py -f login_results/logins_p0.txt -o attack_results/ --mode brute --tier 2

# === 模式3: 单目标深度测试 ===
# 对单个登录框进行全面测试
python scripts/weakpass_attacker.py -u "https://target.edu.cn/admin/login" -o attack_results/ --mode full

# === 模式4: 特定组件专项 ===
# 针对Tomcat/OA等已知脆弱组件
python scripts/weakpass_attacker.py -f login_results/logins_p0.txt -o attack_results/ --mode component --type tomcat

# === 其他选项 ===
# 自定义用户名/密码字典
python scripts/weakpass_attacker.py -f targets.txt -o out/ \
    --users dictionaries/users_edu.txt \
    --pass dictionaries/pass_tier1.txt

# 设置延迟避免WAF封禁
python scripts/weakpass_attacker.py -f targets.txt -o out/ --delay 1500 --threads 3

# 启用验证码OCR(需要ddddocr)
pip install ddddocr
python scripts/weakpass_attacker.py -f targets.txt -o out/ --ocr
```

### 攻击模式详解

#### mode=quick（快速模式，推荐首选）

使用内置 Top20 默认凭据快速扫描，每个目标仅需几秒钟：

```
测试的凭据组合:
admin/(空)     admin/admin      admin/123456
root/root      root/(空)        manager/manager
tomcat/tomcat  test/test         guest/guest
system/system  administrator/(空)  demo/demo
...共20组
```

适合场景：
- 大量目标初筛
- 快速发现低垂果实
- 时间有限时的第一轮扫描

#### mode=brute（字典爆破模式）

使用分层的字典策略进行系统性爆破：

| Tier | 字典文件 | 密码数量 | 适用场景 |
|------|---------|---------|---------|
| Tier 1 | `pass_tier1.txt` | ~40个 | 极高频弱口令，先跑这个 |
| Tier 2 | `pass_tier2.txt` | ~50个 | 高频+edu特色密码 |
| Tier 3 | `pass_tier3.txt` | 变量衍生 | 用户名衍生组合 |

#### mode=full（完整模式）

结合 quick + brute(tier1+2+3)，最全面但耗时最长。

#### mode=component（组件专项）

针对特定组件使用其专有的默认凭据库：

```bash
--type tomcat   # Apache Tomcat默认口令
--type jboss    # JBoss默认口令
--type seeyon   # 致远OA默认口令
--type weaver   # 泛微OA默认口令
--type tongda   # 通达OA默认口令
--type mysql    # MySQL默认口令
--type redis    # Redis未授权
--type pma      # phpMyAdmin默认口令
--type jiaowu   # 教务系统默认口令
--type all      # 所有组件
```

### 输出文件

```
attack_results/
├── successes.json          # 所有成功的登录记录(含完整HTTP包)
├── successes.txt           # 成功摘要(可读格式)
├── failures.log            # 失败日志(用于分析原因)
├── evidence/               # 证据目录
│   ├── target1_request.txt # 每个成功目标的请求包
│   └── target1_response.txt# 每个成功目标的响应包
└── summary.json            # 攻击统计摘要
```

### 成功判定逻辑

脚本通过以下多种方式判断登录是否成功：

1. **HTTP状态码**: 302重定向(常见于登录成功后跳转)
2. **Set-Cookie**: 响应中下发Session/Token Cookie
3. **Grep-Match**: 响应体中出现"欢迎"/"首页"/"dashboard"等关键词
4. **响应长度差异**: 与失败响应长度明显不同
5. **Token/JWT**: 响应体中包含认证Token

---

## Phase 5 — 报告生成（Report）

**进入条件**: Phase 4 的 `successes.json` 中至少有一条成功记录。

**MUST 输出**: 符合SRC提交标准的完整漏洞报告。

### 使用方式

```bash
# 从攻击结果自动生成报告
python scripts/report_generator.py -i attack_results/successes.json -o reports/

# 指定报告语言和模板
python scripts/report_generator.py -i attack_results/successes.json -o reports/ --lang cn --template standard

# 生成单个漏洞的详细报告
python scripts/report_generator.py -i attack_results/successes.json -o reports/ --single 0

# 包含CVSS评分计算
python scripts/report_generator.py -i attack_results/successes.json -o reports/ --cvss

# 导出为Markdown格式(便于复制到SRC平台)
python scripts/report_generator.py -i attack_results/successes.json -o reports/ --format md
```

### 输出文件

```
reports/
├── report_full.md          # 完整报告(Markdown格式)
├── report_full.html        # HTML格式报告(带样式)
├── report_single_00.md     # 单个漏洞独立报告(可分别提交)
├── evidence_bundle.zip     # 证据打包(含截图/HTTP包)
└── submission_checklist.md # 提交前检查清单
```

### 报告结构（自动生成）

每份报告包含以下章节：

1. **标题** — 精确到 endpoint + 漏洞类型
2. **漏洞描述** — 一句话概括
3. **危害等级** — 高危/中危/低危 + CVSS评分
4. **复现步骤** — 每步可执行的curl命令/HTTP包
5. **影响评估** — 业务影响 + 数据影响范围
6. **修复建议** — 具体的技术修复方案
7. **附录** — 证据材料索引

---

## 一键全流程（推荐新手使用）

对于第一次使用的用户，可以按顺序执行以下命令完成全流程：

```bash
# ===== 第一步: 创建工作目录 =====
mkdir -p edu-hunt/{results,logins,attacks,reports}
cd edu-hunt

# ===== 第二步: 资产搜集(Phase 2) =====
python .trae/skills/edu-src-hunter/scripts/edu_recon.py \
  -d TARGET.EDU.CN \
  -o results/ \
  --verify

# ===== 第三步: 登录框发现(Phase 3) =====
python .trae/skills/edu-src-hunter/scripts/login_hunter.py \
  -f results/subs_alive.txt \
  -o logins/ \
  --fingerprint

# ===== 第四步: 弱口令攻击(Phase 4) =====
# 先跑快速模式(几分钟内出初步结果)
python .trae/skills/edu-src-hunter/scripts/weakpass_attacker.py \
  -f logins/logins_p0.txt \
  -o attacks/ \
  --mode quick

# 再跑字典爆破(如果quick没出结果)
python .trae/skills/edu-src-hunter/scripts/weakpass_attacker.py \
  -f logins/logins_p0.txt \
  -o attacks/ \
  --mode brute \
  --tier 1

# ===== 第五步: 生成报告(Phase 5) =====
python .trae/skills/edu-src-hunter/scripts/report_generator.py \
  -i attacks/successes.json \
  -o reports/
```

---

## MCP 工具集成

本 Skill 配合 Burp Suite MCP 工具使用效果更佳：

| 阶段 | MCP 工具 | 用途 |
|------|---------|------|
| Phase 4 | `send_http1_request` | 发送登录请求 |
| Phase 4 | `create_repeater_tab` | 在Repeater中调试登录参数 |
| Phase 4 | `send_to_intruder` | 发送到Intruder批量爆破 |
| Phase 4 | `get_proxy_http_history` | 查看历史流量中的登录请求 |
| Phase 5 | `get_scanner_issues` | 查看Burp Scanner发现的辅助漏洞 |

---

## 文件结构总览

```
edu-src-hunter/
├── SKILL.md                          # 本文件(主入口)
│
├── scripts/                          # 可执行脚本
│   ├── edu_recon.py                  # Phase 2: 资产搜集 + PII Dork(100+条,12大类)
│   ├── login_hunter.py               # Phase 3: 登录框发现
│   ├── weakpass_attacker.py          # Phase 4: 弱口令攻击
│   └── report_generator.py           # Phase 5: 报告生成
│
├── dictionaries/                     # 字典文件
│   ├── users_edu.txt                 # Edu用户名字典(~60个)
│   ├── pass_tier1.txt                # Tier1高频密码(~55个,含EDU专属默认密码)
│   ├── pass_tier2.txt                # Tier2 edu特色密码(~50个)
│   └── pass_tier3.txt                # Tier3衍生密码(规则型)
│
├── references/                       # 参考文档(5份)
│   ├── default_credentials.md        # 各组件默认凭据表 + EDU专属默认密码模式
│   ├── fingerprints.md               # 指纹识别速查表(18种系统)
│   ├── google_dorks.md               # Google Dork语句集(11大章节,含PII/OSINT)
│   ├── captcha_bypass.md             # 验证码绕过技巧(9种方法)
│   └── edu_login_info.txt            # EDU登录框信息搜集实战语法(原始来源)
│
└── templates/                        # 模板文件
    └── src_report_template.md        # SRC报告模板
```

---

## 注意事项与最佳实践

### 新手常见错误

| 错误 | 正确做法 |
|------|---------|
| 一上来就扫整个`.edu.cn` | 先选单个高校，小范围深挖 |
| 并发太高被封IP | threads≤10, delay≥1000ms |
| 跳过Phase 1直接打 | 先确认目标和规则，避免违规 |
| 只跑一种模式 | quick → brute tier1 → tier2 逐步升级 |
| 没保存证据就提交 | 每次成功立即存HTTP包+截图 |
| 爆破全部目标不分优先级 | 先打P0目标，命中率最高 |

### 提高成功率的小技巧

1. **关注寒暑假期间**：高校IT运维可能放松警惕
2. **新上线系统优先**：刚部署的系统常忘记改默认密码
3. **测试/开发环境**：test/dev/stage子域通常安全性更低
4. **非主站资产**：二级学院/部门网站通常比主站更容易突破
5. **凌晨时段操作**：降低被运维人员发现的风险
6. **多目标并行**：同时测多个高校，提高整体成功率

### 出了问题怎么办

| 问题 | 排查方向 |
|------|---------|
| 子域名枚举结果少 | 换更多源/手动加crt.sh/FOFA搜 |
| 存活验证全是超时 | edu站响应慢，加大timeout到15s |
| 登录框检测全是误报 | 调整LOGIN_INDICATORS阈值(hits≥3) |
| 爆破全部失败 | 检查登录表单字段名是否正确匹配 |
| 被WAF封IP | 降低频率/换时间段/加代理池 |
| 能登录但后台无数据 | 可能是测试环境，也算有效漏洞 |
