# 指纹识别速查表

## 使用方法
在 Phase 3 (login_hunter.py) 中,脚本会自动进行指纹识别。本表供手工确认和参考。

## P0级指纹 — 立即攻击(成功率极高)

### Apache Tomcat Manager

**检测特征:**
- URL路径: `/manager/html`, `/manager/status`, `/manager`
- 页面标题: "Tomcat Web Application Manager"
- 页面内容: "Apache Tomcat", "Manager App", "List Applications"
- Server头: `Apache-Coyote/1.1` 或含 `Tomcat`
- 默认端口: 8080

**弱口令率:** ★★★★★ (极高)
**推荐凭据:** tomcat/tomcat, admin/admin, admin/(空)
**进一步利用:** 上传WAR文件获取RCE

---

### 致远OA (Seeyon)

**检测特征:**
- URL路径: `/seeyon/login`, `/seeyon/main/login`
- 页面标题/内容: "致远", "seeyon", "A8", "用友协同"
- Cookie特征: `JSESSIONID` + `login_locale`
- 页面结构: 左侧logo区域有"致远"字样

**弱口令率:** ★★★★★ (极高)
**推荐凭据:** admin/(空), admin/dse6BS34Ta
**已知漏洞:** 多个历史RCE漏洞(CNVD-2019等)

---

### 通达OA (Tongda)

**检测特征:**
- URL路径: `/general/system/login/`, `/general/`
- 页面标题: "通达OA", "Office Anywhere"
- 页面内容: "通达", "tongda", "myoa"
- 特征文件: `/ispirit/im/upload.php` (存在即高危)

**弱口令率:** ★★★★★ (极高)
**推荐凭据:** admin/(空), admin/123456
**已知漏洞:** 文件上传+命令执行链(经典组合拳)

---

### phpMyAdmin

**检测特征:**
- URL路径: `/phpMyAdmin/`, `/phpmyadmin/`, `/pma/`
- 页面标题: "phpMyAdmin"
- 登录框: MySQL logo + 语言选择下拉框
- 特征链接: `doc/html/index.html`

**弱口令率:** ★★★★★ (极高)
**推荐凭据:** root/(空)
**进一步利用:** 日志写shell / 导出文件读取

---

### Alibaba Druid Monitor

**检测特征:**
- URL路径: `/druid/index.html`, `/druid/login.html`
- 页面标题: "Druid Stat Index"
- 页面内容: "数据源", "SQL监控", "Spring监控", "URI监控"
- **注意:** 很多部署无鉴权!

**弱口令率:** ★★★★☆ (高,很多无鉴权)
**推荐凭据:** 直接访问即可
**信息价值:** 可看到数据库连接串(含密码)、慢SQL、活跃会话等

---

### Spring Boot Actuator

**检测特征:**
- URL路径: `/actuator`, `/actuator/env`, `/actuator/health`
- 响应JSON格式: `{"status":"UP",...}` 或环境变量列表
- Header: `X-Application-Context` 或含Spring特征
- **关键端点:** `/actuator/heapdump`(可下载内存dump!)

**弱口令率:** ★★★★☆ (高)
**推荐凭据:** 无需登录即可访问端点
**危害等级:** heapdump = 极高危(可提取所有敏感信息)

---

## P1级指纹 — 当天必打(成功率高)

### 泛微OA (Weaver E-cology)

**检测特征:**
- URL路径: `/weaver/login.jsp`, `/weaver/login`
- 页面标题: "泛微协同办公", "E-cology"
- Cookie: `ecology_JSessionid`

**弱口令率:** ★★★★☆ (高)
**推荐凭据:** sysadmin/1, sa/1

---

### Coremail邮件系统

**检测特征:**
- URL路径: `/coremail/`, `/coremail/index.jsp`
- 页面标题: "Coremail", "邮件系统"
- 特征: 大量edu.cn域名使用此系统

**弱口令率:** ★★★★☆ (高)
**推荐凭据:** admin/(空), coremail/coremail

---

### Apereo CAS统一认证

**检测特征:**
- URL路径: `/cas/login`, `/cas/serviceValidate`
- 页面标题: "Central Authentication Service"
- Logo: Apereo/CAS logo
- 参数: `service=` 回调URL

**弱口令率:** ★★★★☆ (高)
**推荐凭据:** casuser/Mellon, admin/admin

---

### 正方教务系统

**检测特征:**
- URL路径: `/jwglxt/`, `/jwweb/`, `/xk/`
- 页面内容: "正方", "教务管理", "教学管理"
- 技术栈: JSP + Oracle/MySQL
- 特征参数: `xh`(学号), `xm`(姓名)

**弱口令率:** ★★★★★ (极高)
**推荐凭据:** admin/(空)
**额外风险:** SQL注入(极高频发现)

---

### JBoss AS

**检测特征:**
- URL路径: `/jmx-console/`, `/admin-console/`, `/invoker/JMXInvokerServlet`
- 页面标题: "JBoss Management", "JMX Console"
- Server头: 含 `JBoss`

**弱口令率:** ★★★★☆ (高)
**推荐凭据:** admin/admin
**进一步利用:** JBoss RCE(反序列化)

---

### 深信服SSL VPN

**检测特征:**
- URL路径: `/por/login_auth.csp?`, `/cgi-bin/login.cgi`
- 页面内容: "深信服", "SSL VPN", " Sangfor"
- 特征: SSL证书通常为自签

**弱口令率:** ★★★★☆ (高)
**推荐凭据:** admin/admin, admin/sangfor

---

### Nacos配置中心

**检测特征:**
- URL路径: `/nacos/`, `/nacos/v1/auth/users/login`
- 页面标题: "Nacos", "配置管理"
- API: RESTful风格

**弱口令率:** ★★★★☆ (高)
**推荐凭据:** nacos/nacos
**信息价值:** 可查看所有微服务配置(含数据库密码)

---

## P2级指纹 — 有时间再打

### WordPress

**检测特征:**
- URL路径: `/wp-login.php`, `/wp-admin/`
- 页面标题: "Log In ‹ * — WordPress"
- 特征: `/wp-content/`, `/wp-includes/` 目录
- Meta generator: `<meta name="generator" content="WordPress"`

**弱口令率:** ★★★☆☆ (中)
**推荐凭据:** admin/admin
**建议:** 结合XMLRPC爆破或WPScan工具

---

### Swagger UI

**检测特征:**
- URL路径: `/swagger-ui.html`, `/swagger-ui/index.html`, `/v2/api-docs`
- 页面内容: "Swagger UI", "API Documentation"
- JSON响应: OpenAPI/Swagger规范

**弱口令率:** ★★☆☆☆ (低,本身不是登录系统)
**价值:** 信息泄露(API文档暴露全部接口定义)

---

### 用友NC/U8

**检测特征:**
- URL路径: 含 `nccloud`, `uas`, `iuap`
- 页面内容: "用友", "UFIDA", "NC", "Yonyou"
- Cookie: `JSESSIONID`

**弱口令率:** ★★★★☆ (高)
**推荐凭据:** admin/(空), demo/demouser

---

### 金蝶ERP

**检测特征:**
- URL路径: 含 `eas`, `k3cloud`, `kingdee`
- 页面内容: "金蝶", "Kingdee"

**弱口令率:** ★★★★☆ (高)
**推荐凭据:** administrator/(空), demo/888888
