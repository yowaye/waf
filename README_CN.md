# YoWaye WAF — 轻量级 Nginx 反爬 / 反扫描防火墙

> [English](README.md) · [中文](README_CN.md)

![License](https://img.shields.io/badge/license-AGPL--3.0-blue)
![Status](https://img.shields.io/badge/status-alpha-orange)
![Nginx](https://img.shields.io/badge/nginx-OpenResty-green)

**YoWaye WAF** 是一款轻量、自托管的 **Nginx 反爬虫 / 反扫描防火墙**。它给你**现有的
Nginx** 加上**静默工作量证明(PoW)人机验证**、**AI 爬虫与扫描器拦截**、**分层限流**——
**不需要 CDN、不需要反向代理、不改一行业务代码**。只需两行 `include` 接入你现在的
Nginx(OpenResty),把垃圾流量挡在 PHP / 应用 / 数据库之前,降低服务器 CPU 与负载。

面向**自建站**与**宝塔 / 面板**用户:想要 Cloudflare 式的反爬能力,又**不想把流量托管到
CDN**,也不想要 Anubis 那种伤体验、伤 SEO 的拦截跳转页。

- 🛡️ **静默 PoW 验证** —— 真人浏览器后台通过;不跑 JS 的采集器过不了。无跳转页、无点击。
- 🚫 **扫描器 / 恶意 Bot / AI 爬虫拦截** —— `sqlmap`、`.env`/`.git` 探测、
  `GPTBot`/`ClaudeBot`/`Bytespider` 等在进入应用前被 Nginx `444` 关连接。
- 📉 **分层限流与并发上限** —— 全局天花板 + 验证用户更高额度 + 未验证共享 UA 严格桶。
- 🔎 **SEO 友好** —— 百度/Google/Bing 蜘蛛白名单,不影响收录。
- 🪶 **两行接入** —— `include engine.conf;` + `include site.conf;`;前端脚本用
  `sub_filter` 自动注入,**零模板改动**。
- 🧪 **默认安全** —— 出厂为 `monitor`(只记录不拦截),确认无误伤后再切 `on`。

## 竞品对比

| | **YoWaye WAF** | Anubis | 雷池 SafeLine | BunkerWeb |
|---|---|---|---|---|
| 部署形态 | **就地接入现有 Nginx** | 反向代理 | 反向代理 | 反向代理 |
| 额外进程 / 跳数 | **无** | 有 | 有 | 有 |
| 改业务 / 模板 | **不改** | 不改 | 不改 | 不改 |
| 拦截跳转页 | **无(静默)** | 有 | 可选 | 可选 |
| SEO 蜘蛛白名单 | **内置** | 弱 | 有 | 有 |
| 不上 CDN 可用 | **是** | 是 | 是 | 是 |

> YoWaye WAF **不是** L3/L4 抗 DDoS:`444` 仍需 TCP/TLS 握手;PoW 挡不住完整 headless
> 浏览器。安全边界见 [SECURITY.md](SECURITY.md)。

## 快速开始

### 在线安装命令生成器（新手推荐）

访问 <https://yowaye.com/products/waf/install/>，输入域名并选择服务器环境，即可生成可复制、可审查的安装命令。

生成器不会收集服务器密码，不会远程登录服务器，默认以 monitor 模式安装。执行前可以查看完整脚本。

如果你更喜欢手动方式，下面的 `curl` 一键安装依然可用。

### 手动一键安装

一键安装——自动识别宝塔/aaPanel/裸机环境、校验 Nginx 模块、**列出你的站点让你勾选**。
安装本身不动任何 Nginx 配置;所有改动先备份、过 `nginx -t`、失败自动还原:

```bash
curl -fsSL https://raw.githubusercontent.com/yowaye/waf/main/install.sh | sudo bash
# 国内服务器加速:
curl -fsSL https://mirror.ghproxy.com/https://raw.githubusercontent.com/yowaye/waf/main/install.sh \
  | sudo YWAF_MIRROR=https://mirror.ghproxy.com/ bash
```

> 注意用管道写法。`sudo bash <(curl …)` 会报 `/dev/fd/63: No such file or directory`
> ——sudo 会关闭继承的文件描述符,进程替换的 fd 在 sudo 里不存在;已经是 root 时
> `bash <(curl …)` 才可用。管道下交互选站点不受影响(脚本直接读 /dev/tty)。

之后随时按域名 / 交互式 / 自定义路径给站点开启保护:

```bash
ywaf sites                    # 列出识别到的站点('*' = 已保护)
ywaf enable 你的域名           # 宝塔 vhost / server_name 都能匹配
ywaf enable                   # 交互式勾选
```

也可以手动接入——本质就是两行 include:

```nginx
# http {} 里
include /etc/nginx/ywaf/engine.conf;

# 要保护的 server {} 里
include /etc/nginx/ywaf/site.conf;
```

```bash
ywaf detect         # 看看识别到了什么:面板、nginx 路径、模块
ywaf gen-secret     # 生成 32 字节共享密钥(权限 640)
ywaf reload         # nginx -t 通过后重载
# 默认 monitor 模式;在 /etc/nginx/ywaf/ywaf.conf 里设 $waf_mode "on"; 才开始拦截
```

### 看看你的站到底在被谁访问

`ywaf report` 用**与拦截时完全相同的规则集**分析访问日志,让你在开启拦截**之前**
就看清采集器、扫描器、伪造蜘蛛占了多少流量。只读,不修改任何配置:

```bash
ywaf report                       # 自动识别已保护站点的访问日志
ywaf report /path/to/access.log   # 或直接指定
```

兼容 nginx 默认 combined 日志格式,也支持 ywaf 自带的 `waf` 格式;并会对声称是
百度/谷歌/必应的来源做反向 DNS 校验——**伪造的 `Baiduspider` 会被单独列出来**,
而不是当成真蜘蛛放行。

各环境细节(宝塔/aaPanel、1Panel、Docker、卸载):[docs/deploy.md](docs/deploy.md)。

**推荐并正式支持原版 OpenResty。** 它已经提供 `ngx_http_lua_module`、
`resty.sha256` / `resty.string` / `resty.random` 与 LuaJIT `bit`，可完成 Lua-only
HMAC-SHA256；**无需任何 luarocks/opm 包**、额外 Nginx 模块或重新编译。宝塔/aaPanel
用户只需在面板中切换到 OpenResty 版本，再重新运行安装脚本。

自定义 Nginx 属于高级、尽力支持场景：必须带 `ngx_http_lua_module` 和 LuaJIT `bit`，并把
兼容的 `resty.sha256` / `resty.string` / `resty.random` 安装到 `lua_package_path` 可访问的
位置。`ywaf detect` 对 `nginx -V` 的判断仅供参考；最终以安装后 `ywaf test` 的配置测试为准。
如果已人工确认依赖完整，但 `nginx -V` 没有可识别标记，可使用高级开关
`YWAF_ASSUME_LUA=1`；接入 include 后必须立即运行实际配置测试。详见
[自定义 Nginx 部署说明](docs/deploy.md#deployment-guide)。

验证 Cookie 在服务端 rewrite 阶段由 Lua 校验，并绑定客户端 IP 与完整 User-Agent。由旧版
MD5 Cookie 格式升级时，现有 Cookie 会失效；浏览器会在后台静默重新验证并取得新的
HMAC-SHA256 Cookie。

## 配置项(全部可选,均有安全默认)

```nginx
set $waf_mode       "monitor";  # monitor 只记录 | on 拦截 | off 关闭
set $waf_pow_level  "3";        # PoW 难度(前导十六进制零个数)
set $waf_inject     "1";        # 是否自动向 HTML 注入前端脚本
set $waf_behind_cdn "0";        # 仅当前置可信 CDN 时设 1(需先配 real_ip)
```

**交互式验证门按域名开启**(`ywaf challenge on <域名>`),与 `monitor`/`on` 无关——
列入名单的域名在这两种模式下都会验证。但 `$waf_mode "off"` 是总开关,**会连验证门
一起停掉**。若只想保留验证门、关掉其余防护,请停留在 `monitor` 模式。

## 状态

**Alpha。** 由一套生产环境的 Nginx/Symfony 加固部署移植而来,并已在 OpenResty 上端到端验证
(`tests/harness`:`nginx -t` + 完整验证链路 + 444 拦截)。用于生产前请在自己的目标环境复测。

## 许可

**[AGPL-3.0](LICENSE)，双授权。** 任何网站都可免费使用,**包括商业网站**——
不限站点数、不限 QPS、没有"仅限非商业用途"的条款。

**用它保护你自己的网站,不产生任何义务。** AGPL 只在你**分发修改版,或把修改版
作为网络服务提供给他人**时才有要求——此时该版本同样需要以 AGPL 公开。

**商业授权**可解除该义务。以下场景需要购买:

- 将 YoWaye WAF(无论是否修改)集成进**闭源产品或硬件设备**销售;
- 以**托管/代管服务**形式提供给客户,且不愿公开你的修改;
- 打包进**控制面板、主机套餐或 OEM 发行版**,且不愿履行 AGPL 的源码公开义务。

上述场景在 AGPL 下同样是**允许**的——只要你公开相应源码。商业授权的作用是让你
**不必公开**,它买的是豁免,不是许可。

另行提供:白标(去除署名链接)、每日更新的威胁情报源、多站点集中管理。
商业授权咨询:<https://yowaye.com/products/waf>

提交贡献需签署 [CLA](CLA.md)——正是它保证了双授权得以成立,详见
[CONTRIBUTING.md](CONTRIBUTING.md)。

---
<sub>关键词:nginx 反爬、反爬虫、反扫描、人机验证、工作量证明、AI 爬虫拦截、
拦截 GPTBot/ClaudeBot/Bytespider、防扫描、限流、OpenResty Lua、自托管、宝塔、不用 CDN、
SEO 友好、Cloudflare 替代、Anubis 替代、雷池平替。</sub>
