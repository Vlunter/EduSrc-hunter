# Google Dork 语句集 (Edu教育行业专用)

## 使用方法
将以下语句复制到 Google 搜索框中,替换 `{domain}` 为目标域名(如 `tsinghua.edu.cn`)

---

## 一、登录页搜索 (最常用)

```
site:{domain} login
site:{domain} inurl:login
site:{domain} inurl:admin
site:{domain} intitle:"系统登录"
site:{domain} intitle:"管理后台"
site:{domain} intitle:"用户登录"
site:{domain} intitle:"管理员登录"
site:{domain} intitle:"后台管理"
```

## 二、敏感信息泄露

### 默认密码/文档泄露

```
site:{domain} "默认密码" OR "初始密码"
site:{domain} "default password" OR "initial password"
site:{domain} "用户名" "密码" filetype:pdf
site:{domain} "帮助" "登录" "账号" filetype:htm
```

### 备份文件/配置文件

```
site:{domain} filetype:sql
site:{domain} filetype:bak
site:{domain} filetype:conf "password"
site:{domain} filetype:ini "password"
site:{domain} filetype:xml "password"
site:{domain} filetype:properties "password"
site:{domain} filetype:yml OR filetype:yaml "password"
site:{domain} filetype:env
site:{domain} filetype:log "error" OR "exception"
```

### 数据库备份

```
site:{domain} filetype:sql "INSERT INTO" OR "CREATE TABLE"
site:{domain} filetype:mdb  # Access数据库
site:{domain} filetype:db    # SQLite数据库
```

### Git/SVN泄露

```
site:{domain} inurl:.git/config
site:{domain} inurl:.svn/entries
site:{domain} inurl:.hg/
```

## 三、技术栈识别

### Java/JSP系统 (edu行业最高发)

```
site:{domain} inurl:jsp
site:{domain} inurl:do   # Struts2框架
site:{domain} inurl:action  # WebWork/Struts
site:{domain} "Apache Tomcat"
site:{domain} "JBoss" OR "WildFly"
site:{domain} "Jetty"
site:{domain} "Resin"
site:{domain} "WebLogic"
```

### ASP.NET/IIS

```
site:{domain} inurl:asp OR inurl:aspx
site:{domain} "ASP.NET"
site:{domain} "IIS/"
```

### PHP系统

```
site:{domain} inurl:php
site:{domain} "Powered by PHP"
site:{domain} "X-Powered-By: PHP"
```

### Python/Django

```
site:{domain} inurl:py OR inurl:django
site:{domain} "Django"
site:{domain} "debug page" OR "Django error"
```

## 四、特定组件搜索 (高价值)

### OA办公系统

```
# 致远OA
site:{domain} "致远" OR "seeyon" OR "A8"

# 泛微OA
site:{domain} "泛微" OR "weaver" OR "e-cology"

# 通达OA
site:{domain} "通达" OR "tongda" OR "Office Anywhere"

# 用友
site:{domain} "用友" OR "UFIDA" OR "NC" OR "U8"

# 金蝶
site:{domain} "金蝶" OR "kingdee" OR "EAS"
```

### 中间件/监控

```
# Tomcat
site:{domain} "Tomcat Manager" OR "Tomcat Web Application Manager"
site:{domain} inurl:"manager/html"

# Druid
site:{domain} "Druid Stat" OR "Druid Monitor"
site:{domain} inurl:druid/index

# Swagger
site:{domain} "Swagger UI" OR "swagger-ui"
site:{domain} inurl:swagger-ui.html

# Actuator
site:{domain} "actuator/env" OR "actuator/heapdump"
site:{domain} inurl:actuator

# Nacos
site:{domain} "Nacos" OR "配置管理"

# phpMyAdmin
site:{domain} "phpMyAdmin" OR "phpmyadmin"
```

### 教务/业务系统

```
# 教务系统
site:{domain} "正方" OR "金智" OR "强智"
site:{domain} "教务管理" OR "教学管理"
site:{domain} inurl:jwglxt OR inurl:jwweb

# 邮件系统
site:{domain} "Coremail" OR "邮件系统"

# VPN
site:{domain} "SSL VPN" OR "深信服" OR "sangfor"
site:{domain} "VPN login" OR "vpnlogin"

# CAS统一认证
site:{domain} "CAS" OR "Central Authentication Service"
site:{domain} inurl:cas/login

# 一卡通
site:{domain} "一卡通" OR "ecard" OR "校园卡"

# 图书馆
site:{domain} "图书馆" OR "libopac" OR "汇文"
```

## 五、API接口暴露

```
site:{domain} inurl:api
site:{domain} inurl:api/v1
site:{domain} inurl:rest
site:{domain} inurl:service
site:{domain} inurl:json
site:{domain} "swagger" OR "openapi" OR "api-docs"
site:{domain} "API Documentation"
```

## 六、测试/开发环境 (低安全防护)

```
site:{domain} "test" OR "dev" OR "staging" OR "beta"
site:{domain} inurl:test OR inurl:dev OR inurl:staging
site:{domain} "demo" OR "演示"
site:{domain} "localhost" OR "127.0.0.1" OR "internal"
site:{domain} "DEBUG" OR "debug=true"
site:{domain} "stack trace" OR "exception" OR "error"
```

## 七、目录列表/索引

```
site:{domain} intitle:"index of"
site:{domain} intitle:"index of" "parent directory"
site:{domain} intitle:"index of" backup
site:{domain} intitle:"index of" admin
site:{domain} intitle:"index of" config
site:{domain} intitle:"index of" database
site:{domain} intitle:"index of" password
site:{domain} intitle:"index of" "bin" OR "exe"
```

## 八、高级组合搜索

```
# 同时搜OA + 弱口令提示
(site:{domain} ("致远" OR "泛微" OR "通达")) AND ("默认" OR "初始")

# 搜JSP + 管理后台
site:{domain} (inurl:jsp) AND (inurl:admin OR intitle:"管理")

# 搜测试环境 + 登录页
site:{domain} (inurl:test OR inurl:dev) AND (intitle:"登录" OR inurl:login)

# 搜配置文件 + 密码
site:{domain} (filetype:conf OR filetype:properties) AND ("password" OR "passwd")
```

---

## 九、EDU学籍/PII信息搜集 (高价值! 可用于社工字典构建)

> **用途**: 收集目标学校的学号格式、学生姓名、身份证号等敏感信息,用于构建针对性的弱口令爆破字典。
> **合规提示**: 搜集到的信息仅用于授权安全测试,不得用于非法目的。

### 9.1 学号格式提取

```
# 学号直接出现在页面中(最常见)
site:{domain} "2024" intext:"学号" OR intext:"202400"
site:{domain} "学号：" -filetype:pdf
site:{domain} "2024级" intext:"名单"

# 学生名单/公示
site:{domain} ("公示" OR "名单") ("学生" OR "本科生")
site:{domain} ("奖学金" OR "助学金" OR "评优") ("公示" OR "名单")

# 身份证信息(极高危!)
site:{domain} intext:"身份证" (filetype:pdf OR filetype:xls OR filetype:doc)
site:{domain} filetype:xls "学号" "身份证"
site:{domain} "sfz" (filetype:pdf OR filetype:xls OR filetype:doc)
site:{domain} "学号" "姓名"

# 毕业生信息
site:{domain} "毕业生" ("名单" OR "公示")
site:{domain} "学位" "授予" "公示"

# 教师信息(工号+姓名)
site:{domain} ("教师" OR "教职工") ("简介" OR "名录" OR "通讯录")
```

### 9.2 高价值公示页面 (含完整PII)

| 公示类型 | 含有信息 | Dork语句 |
|---------|---------|---------|
| **转专业公示** | 学号+姓名+原专业+转入专业 | `site:{domain} "转专业" "公示" "学号"` |
| **奖学金/助学金** | 学号+姓名+困难等级 | `site:{domain} ("奖学金" OR "助学金") "公示" "学号"` |
| **推免研究生** | 学号+姓名+综合成绩 | `site:{domain} ("推免" OR "免试") "研究生" "公示"` |
| **优秀毕业生** | 学号+姓名+专业 | `site:{domain} "优秀毕业生" "公示" "学号"` |
| **困难学生认定** | 学号+姓名+家庭情况 | `site:{domain} "困难学生" "认定" "公示"` |
| **竞赛获奖** | 学号+姓名+指导老师 | `site:{domain} ("挑战杯" OR "互联网+" OR "数学建模") "公示"` |
| **党员发展** | 学号+姓名+班级 | `site:{domain} ("党员" OR "发展对象") "公示"` |
| **违纪处分** | 学号+姓名+处分原因 | `site:{domain} ("处分" OR "通报") "公示"` |

### 9.3 文件型PII定向搜索

```
# PDF格式的学号/名单/公示(最常见发布形式)
site:{domain} filetype:pdf "学号"
site:{domain} filetype:pdf "名单"
site:{domain} filetype:pdf "公示"

# Excel格式的学生数据(结构化,更易提取)
site:{domain} filetype:xls "学生"
site:{domain} filetype:xlsx "名单"
site:{domain} filetype:xls ("学号" OR "姓名" OR "身份证")
```

### 9.4 EDU子站定向枚举 (高价值目标)

```
# 各部门子站 — 这些子站通常安全防护较弱!
site:xxzx.{domain}     # 信息中心(常含内网工具/管理后台)
site:ywtb.{domain}     # 一表通(密码修改系统,极有价值!)
site:lib.{domain}      # 图书馆系统
site:jwc.{domain}      # 教务处(正方/金智教务)
site:xsc.{domain}      # 学生处
site:cwc.{domain}      # 财务处
site:rsc.{domain}      # 人事处
site:nic.{domain}      # 网络中心
site:mail.{domain}     # 邮件系统(Coremail等)
site:vpn.{domain}      # VPN(深信服等)
site:oa.{domain}       # OA办公系统
site:card.{domain}     # 一卡通系统
site:kyc.{domain}      # 科研处
site:zs.{domain}       # 招生办
site:alumni.{domain}   # 校友会
```

---

## 十、外部数据源补充搜集 (OSINT扩展)

> 当Google Dork搜不到足够信息时,使用以下外部平台进行补充情报搜集。

### 10.1 学术数据库

```
知网/CNKI:
  搜索 "{学校全名}" + 论文作者
  → 作者单位通常含学号或可反查到导师/实验室信息
  → 硕博论文致谢部分可能暴露导师邮箱/联系方式

万方/维普:
  同上,交叉验证
```

### 10.2 代码托管平台

```
GitHub:
  搜索 "{域名}" 或 "{学校英文缩写}"
  → 学生作业代码可能含学号注释
  → 配置文件可能泄露数据库连接串/API Key
  → .git目录可能包含历史提交中的敏感信息

Gitee(码云):
  同上,国内高校学生更多使用Gitee
  → 搜索 学校名 + "作业" / "实验" / "课程设计"
```

### 10.3 技术社区

```
CSDN / 博客园:
  搜索 "{学校缩写}" + "学号"
  → 学生发帖求助时可能贴出学号/错误信息/系统URL
  → 教师分享的教程可能含测试账号

知乎 / 知乎专栏:
  搜索 "{学校名}" + "教务系统" / "选课" / "一卡通"
  → 可能暴露系统名称/登录方式/已知问题

掘金 / SegmentFault:
  技术问题讨论,可能暴露内部技术栈
```

### 10.4 社交媒体/论坛

```
QQ群:
  搜索 "{学校名}" 相关QQ群
  → 群文件中可能有共享的账号/密码
  → 群公告可能有系统使用说明

百度贴吧:
  "{学校全称}" 吧 / "{学校简称}" 吧
  → 学生吐槽/经验分享帖可能含系统信息
  → 新生入学攻略可能含默认密码说明

微博:
  搜索 "@{学校官方微博}" + "系统维护" / "密码重置"
  → IT部门的公告可能暴露系统名称和默认策略

B站:
  搜索 "{学校名}" + "教务" / "选课" / "一卡通"
  → 录屏教程可能暴露后台界面和操作流程
```

---

## 十一、EDU账号公开信息来源地图

```
┌─────────────────────────────────────────────────────────────┐
│           EDU 账号公开信息来源地图                            │
├──────┬───────┬──────┬──────┬──────┬──────┬──────┬──────────┤
│ 学籍  │ 科研  │ 竞赛  │ 奖助  │ 招聘  │ 论坛  │ 泄露  │ 社工  │
│ 信息  │ 成果  │ 名单  │ 公示  │ 信息  │ 社区  │ 数据库 │工程   │
│      │       │      │      │      │      │      │      │
│学号+ │作者ID│参赛者│获奖者│教师工│注册用│历史泄│钓鱼/  │
│姓名  │学号   │学号  │学号  │号+姓名│户名   │露事件 │伪装  │
└──────┴───────┴──────┴──────┴──────┴──────┴──────┴──────────┘

各来源利用方式:

1. 学籍信息 → 提取学号格式 + 姓名 → 构建用户名字典
2. 科研成果 → 提取作者学号/工号 → 验证账号有效性
3. 竞赛名单 → 批量获取活跃学号 → 缩小爆破范围
4. 奖助公示 → 获取困难学生名单 → 结合身份证后6位规则
5. 招聘信息 → 获取教师工号+姓名 → 测试OA/邮件系统
6. 论坛社区 → 历史帖子可能含默认密码/操作手册链接
7. 泄露数据库 → HaveIBeenPwned / 暗网监控 edu.cn 邮箱
8. 社工工程 → 针对性钓鱼获取凭据(仅限授权红队场景)
```

---

## FOFA / 鹰图 语句补充

### FOFA

```fofa
domain="edu.cn" && title="登录"
domain="edu.cn" && body="用户名" && body="密码"
domain="edu.cn" && app="致远OA"
domain="edu.cn" && app="泛微"
domain="edu.cn" && banner="Apache Tomcat"
domain="edu.cn" && port="8080"
domain="edu.cn" && protocol="ftp" && banner="vsftpd"
```

### 鹰图 (Hunter)

```hunter
web.title="登录" && domain="edu.cn"
web.body="用户名" && domain="edu.cn"
app="Apache Tomcat" && domain="edu.cn"
app="致远" && domain="edu.cn"
app="Swagger UI" && domain="edu.cn"
```
