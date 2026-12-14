# xia XSS V1.2（仿瞎注）

> 仿照 [xia SQL(瞎注)](../xia_sql) 写的 Burp 反射型 XSS 探测插件，界面布局参考 [HaE](../HaE)。
> 原理：**逐个把参数值替换为纯随机字符串，返回包中出现该随机字符就标记 ✔**（存在反射，可能存在 XSS），最终确认需人工介入。

## 更新记录

### V1.2
* **隐藏参数提取测试**（默认开启，配置页「监控与处理 → 测试隐藏参数」可关）：响应为 HTML/JS 等可执行内容（或 JSON）时，按优先级从响应体提取参数名——隐藏/普通表单控件 name、`<meta name>`、JS `var/let/const` 与 `window.xxx` 赋值、页面/脚本里的 URL query 键、JSON 对象键（过滤请求中已有参数、token/csrf 等跳过名单、非法标识符，单请求最多 12 个，可在「性能与操作 → 隐藏参数上限」调整，**填 0 = 不限制**），自动以空值追加到请求的 JSON 对象 / XML 根节点 / form body / URL query 后，同样用随机字符串逐个测试反射；追加不破坏原有参数偏移与 Content-Length。明细中该类参数标记为「隐藏参数」。

### V1.1
* **xray 式上下文分级确认**（默认开启，配置页「监控与处理」里可关）：反射命中后自动发起分级 probe，逐级验证「存在反射」是否升级为「已确认可执行」（详见「检测原理」第 4 条）。命中时 Burp 高亮由青色（仅反射）升级为橙色（已确认），HTTP history 里可直接过滤。
* **配置页输入卡顿修复**：自定义 payload / 可解析类型两个多行文本域改用固定首选尺寸 + `getScrollableTracksViewportWidth()` + 自动换行，滚动条策略收敛（关闭水平滚动条、垂直大步长）；文本域同步改为 **150ms 防抖**（每次按键只重置计时器，停顿 150ms 后才落盘），避免光标卡顿、文本不实时显示。
* **配置项不生效修复**：`syncConfig` 引用了从未初始化的「请求类型」文本框，导致每次 UI 改动同步配置时抛 NPE、`cfg` 永远停留在启动值——白名单、xray 开关等所有界面配置都不生效。已补建该文本框，同步逻辑改为空值容错；白名单开关改用独立布尔状态（不再依赖按钮文字）；修复 `*.example.com` 通配匹配失效，纯域名项只匹配主机名（不再按 URL 子串误放行）。
* **自动定位改用 Montoya 原生 API**（同 HaE）：从回调对象反射取得 Montoya API，请求/响应包改用 `HttpRequestEditor`/`HttpResponseEditor` 显示，点明细行时直接调用 `setSearchExpression` 完成搜索框填充、命中数与高亮定位（旧版 IMessageEditor 搜索框只认真实键盘事件，程序写入不触发）。取不到 Montoya API 时自动回退旧版编辑器与合成按键方案。

## 检测原理

1. **Content-Type 判定**：默认按**响应** `Content-Type` 属于 XSS 可解析类型才测试（XSS 能否被浏览器解析由响应决定）。默认可解析类型：
   `text/html`、`application/xhtml+xml`、`text/plain`、`text/javascript`、`application/javascript`、`application/x-javascript`、`text/ecmascript`、`application/ecmascript`、`text/xml`、`application/xml`、`application/*+xml`、`image/svg+xml`、`application/rss+xml`
   完整列表在「配置 → Content-Type 判定」中展示，**可直接修改**（逗号分隔、支持 `*` 通配）、一键恢复默认；另可切换四种判定依据：响应（推荐）/ 请求 / 任一 / 两者。
2. **参数替换**：逐个把 URL / Body（表单、JSON、XML）/ Cookie（可选开关）的参数值替换为**纯随机小写字母+数字**（默认长度 10，界面可配），无任何可读前缀。
3. **回显判断**：发送替换后的请求：
   * 随机字符出现在响应体或响应头 → `✔`
   * 自动排除误报：原始响应本来就含这串字符的不算
   * 兼容 UTF-16 等插入空字节的编码
   * 并分析**反射上下文**：`<script>` 内 / 标签属性（引号内外）/ HTML 注释内 / 正文等，辅助人工判断能否真正执行
4. **xray 式上下文分级确认**（默认开启，配置页「监控与处理」里可关）：反射命中后自动把"存在反射"升级为"已确认可执行"：
   * **上下文识别**：从首个回显点向前回扫，判定反射点位于 HTML 注释 / `<title>` / `<textarea>` / `<script>`（再分双引号字符串、单引号字符串、裸 JS）/ 标签属性（再分引号内外、URL 型属性如 href/src、事件属性 onclick 里的 JS 字符串）/ 正文。
   * **逐级确认**：按上下文发送对应的分级 probe，**每一级都必须原样（区分大小写）回显**才进入下一级，任一级失配即中断（保留原反射结论）。t=随机 10 位标签名，w=随机 8 位词：

     | 反射上下文 | 确认链 | 确认 payload |
     |---|---|---|
     | 正文 | `<t>` → `<sCrIpT>t</ScRiPt>` | `<sCrIpT>alert(1)</ScRiPt>` |
     | 注释 | `--><t>` → `--><sCrIpT>t</ScRiPt>` | `--><sCrIpT>alert(1)</ScRiPt>` |
     | title | `</TiTlE><t>` → `</TiTlE><sCrIpT>t</sCrIpT>` | `</TiTlE><sCrIpT>alert(1)</sCrIpT>` |
     | textarea | 同 title，闭合 `</tExTaReA>` | 同上 |
     | 双引号属性 | `"w="` → `">w` → `"><t>` → `"><sCrIpT>t</ScRiPt>` | `"><sCrIpT>alert(1)</ScRiPt>` |
     | 单引号属性 | 同上，`'` 变体 | `'><sCrIpT>alert(1)</ScRiPt>` |
     | URL 属性（href/src…） | `javascript:w` | `javascript:prompt(1)//` |
     | script 双引号串 | `w` → `"-w-"` | `"-prompt(1)-"` |
     | script 单引号串（含 onclick 内） | `w` → `'-w-'` | `'-prompt(1)-'` |
     | 无引号属性 | `<t>` → `<sCrIpT>t</ScRiPt>`（注入的 `>` 提前闭合原标签，等价正文） | 同正文 |
   * **随机大小写**：确认链里 `<script>`、`</title>`、`</textarea>` 每个字母独立随机大小写（如 `sCrIpT`/`ScRiPt`）——浏览器大小写不敏感照样执行，而服务端只要做了转义/过滤/大小写改写就会失配，末级原样回显即高置信可执行。
   * **否决误报**：服务端对值做 HTML 转义（`<`→`&lt;`）或大小写改写时，确认链第 1 级即中断，不会误报。
5. **HaE 式命中标记**：命中时在 Burp 原始流量上打高亮 + 备注，HTTP history 里可直接过滤定位。**青色**=仅反射命中（`xia XSS ✔ 参数名 | 随机字符 | 上下文`）；**橙色**=分级确认通过（`xia XSS 已确认 参数名 | payload`）。明细里每级确认请求单独记录（`xray 第 n/m 级通过/中断`）。
6. **隐藏参数测试**（默认开启，配置页可关）：响应 `Content-Type` 属于浏览器可解析类型（或为 JSON）时，按可信度从高到低从响应体提取候选参数名：
   1. `<input type="hidden" name="...">`
   2. 其它表单控件（`input`/`select`/`textarea`/`button`）的 `name`
   3. `<meta name="...">`
   4. JS 变量：`var/let/const` 声明、`window.xxx` / `window["xxx"]` 赋值
   5. 响应中出现的 URL query 键（链接、fetch/axios 地址、HTML 实体 `&amp;` 均已覆盖）
   6. JSON / 脚本对象的键名

   排除请求中已有参数、跳过参数名与非法标识符后（默认单请求最多 12 个，「隐藏参数上限」可改，填 0 = 不限制；该上限只约束隐藏参数，不受「单请求最多参数数」影响），以空值追加到请求的 JSON 对象 / XML 根节点 / form body / URL query，再按普通参数用随机字符串逐个测试反射。追加位置在原有参数之后，不影响原有偏移；multipart 等无法安全追加的 body 会退化为追加到 URL query。

## 界面布局（参考 HaE）

单个 Burp Tab「xia XSS」，内部两个子目录：

* **请求**：上部「原始流量 | 探测明细」双表格（分隔条可拖动），下部请求包/响应包**并排同时显示**，底部状态条（请求/探测/命中/扫描中计数 + 清空列表）。
* **配置**：五个分组面板——监控与处理 / Content-Type 判定 / 范围过滤 / 性能与操作 / 自定义 payload。

**快速定位**（参考 HaE）：

* 点探测明细任意一行 → 随机字符自动填入下方请求/响应包**自带搜索框**并高亮（反射失败时自动遍历编辑器组件树填入；仍失败则复制剪贴板兜底）
* 点击自动复制：明细行复制随机字符，主表行复制 URL，均带状态条提示
* 表格右键菜单：复制随机字符 / Payload / 参数名 / URL

## 插件截图

**请求页**（双表格 + 请求/响应并排）：

![请求页演示](request.png)

**配置页**（分组面板）：

![配置页演示](config.png)

## 配置项（修改即时生效，点「保存启动参数」持久化）

| 分组 | 配置项 |
|---|---|
| 监控与处理 | 启动插件（总开关）、监控 Proxy / Repeater / Scanner·Intruder·Target·Spider、测试 Cookie、排除静态资源类型、跳过二进制请求/响应、自动编码 payload、追加模式（保留原值）、允许响应缺少 Content-Type、xray 式上下文确认（自动验证可执行）、测试隐藏参数（从响应提取并追加测试） |
| Content-Type | 判定依据（响应/请求/任一/两者）、可解析类型列表（可改、可恢复默认） |
| 范围过滤 | 域名白名单（支持 `*.example.com`）、域名黑名单（**默认 `edu.cn,gov.cn`**）、排除路径、资源类型列表、请求方法、端口白/黑名单、跳过参数名 |
| 性能与操作 | 随机串长度（4-32）、单请求最多参数数、隐藏参数上限（0=不限制）、最大响应 KB、并发线程数、请求间隔 ms、保存/重载/应用线程数 |
| 自定义 payload | 启用开关、是否同时保留随机探测、`%s`/`{RAND}`=随机字符、`{V}`=参数原值、`#` 注释，随插件点「加载/重新加载 payload」持久化 |

### 默认排除规则

* **排除路径**（增删改/注册等写操作接口，默认关键词）：
  `add, create, new, insert, save, edit, update, modify, del, delete, remove, destroy, register, signup, upload, import, bind`
  匹配策略：关键词含 `/` 时对整个路径包含匹配（如 `/api/user/add`）；否则按 `/ _ - .` 分段精确匹配——`add` 命中 `/user/add`，不误伤 `/addressbook`。
* **资源类型列表**（URL 后缀，默认含前端与静态资源）：
  `js, ts, jsx, tsx, mjs, cjs, map, css, woff, woff2, ttf, eot, otf, jpg, jpeg, png, gif, ico, webp, bmp, mp3, mp4, avi, mov, wmv, pdf, zip, rar, 7z, gz, tar, exe, dll, doc, docx, xls, xlsx, ppt, pptx, apk, iso, bin, swf`
  （`svg` 不在默认列表——它是 XSS 可解析类型）
* **跳过参数名**：`token, csrf, _csrf, csrf_token, nonce, sign, signature, sig, captcha, verifycode, password, passwd, pwd, secret, __viewstate, __eventvalidation, file, upload`

## 开关与去重

* **总开关绝对生效**：关闭瞬间清空线程池排队任务，进行中的探测立即中止（主表状态标 `stopped`）；所有配置修改即时生效，无需点保存（保存仅用于持久化）。
* **去重**：`MD5(不带参数的URL + 方法 + 参数名/位置列表)`，同指纹只扫一次，跳过时有日志提示；右键 `Send to xia XSS` 强制重扫（跳过去重、不受静态/路径过滤限制）；「清空列表」重置去重记录。
* 每个过滤环节（白名单/黑名单/端口/方法/排除路径/静态类型/二进制/响应过大/Content-Type/去重）跳过时都有对应日志，方便定位"为什么没测"。

## 编译

```sh
# 无参数时自动下载 burp-extender-api jar
./compile.sh
# 或指定 Burp 自身 jar 作为 classpath
./compile.sh "/Applications/Burp Suite Professional.app/Contents/Resources/app/burpsuite_pro.jar"
```

生成 `xia_xss.jar`，在 Burp `Extender → Add` 加载。默认 JDK 1.8 编译（与 xia_sql 一致），产物兼容 Burp 当前版本。

## 配置文件

* `xia_XSS_config.ini`：启动参数（可用 `-Dxiaxss.config=<path>` 覆盖路径）
* `xia_XSS_diy_payload.ini`：自定义 payload（可用 `-Dxiaxss.payload=<path>` 覆盖）

## 注意

* 插件只检测**反射**，不验证 JS 是否真正执行；反射点在属性/JS 上下文时，用自定义 payload 功能人工构造闭合语句继续验证。
* 探测请求由插件直接发出（不经过 Proxy 监听），不会造成递归扫描。
* 仅用于**授权范围内**的安全测试。
