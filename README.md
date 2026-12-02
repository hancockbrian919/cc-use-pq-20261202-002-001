# 快维案件身份交接台

企业负责人登记案件和材料摘要，可以直接办理，也可以向指定代理员发出限时授权。代理员核验自己的口令并接受授权后，才能按选定的服务范围签发交接凭证。窗口经办人重新核验口令后在凭证指定窗口确认。案件状态、凭证的兑付结果、冻结回执与审计事件在同一事务内写入。材料正文由提交方线下保管，服务只接收 SHA-256 摘要。

系统内的预审、调解、审务转交是合成场景采用的办理顺序。服务运行在本机回环地址，信任本机登记员及数据库所在主机的文件权限。Python 3.11 以上及其 SQLite 3.35 以上可运行，无须安装第三方包。

## 启动与维护

```sh
python3 -m unittest discover -s tests -v
python3 -m compileall -q patent_gate tests
python3 -m patent_gate demo
python3 -m patent_gate init
python3 -m patent_gate create-key
python3 -m patent_gate serve
```

演示会生成一组临时的企业、代理机构和受理窗口，完成三个阶段的交接并输出案件、回执及审计校验结果。本机服务默认监听 `127.0.0.1:8053`。通过主命令的 `--db` 和 `--key` 为不同实例指定独立路径。签发密钥须与数据库分开保管，回执包核对和签发请求重试均使用生成时的同一密钥。

登记员可用 `import-roster` 导入权限为 `0600` 的本地 JSON 文件。文件含 `version`（值为 1）、`organisations`、`people`、`desks`，三个集合均为数组。机构项使用 `id`、`label` 和 `kind`。人员项使用 `id`、`label`、`organisation`、`role` 和初始 `password`，文件导入后交由登记员按本机凭据流程处理。窗口项使用 `id`、`label`、`organisation`、`region` 和 `action`。一份名册任何一项失败会整体回滚。

| 机构种类 | 可登记的岗位 |
| --- | --- |
| 企业 `enterprise` | 负责人 `controller`、审计员 `auditor` |
| 代理机构 `agency` | 负责人、代理员 `agent`、审计员 |
| 服务机构 `service` | 负责人、窗口经办人 `clerk`、审计员 |

同一服务机构的有效经办人可在本机构有效窗口确认。窗口按地区与办理种类登记。种类为预审 `precheck`、调解 `mediation` 和审务转交 `court_referral`。标识为 3 至 64 位小写字符，首位为英文字母，其余允许英文字母、数字、下划线和连字符。接口时间使用 UTC Unix 秒。期限采用左闭右开区间。

登记员可通过 `activation` 暂停或启用机构、人员、窗口。暂停机构或窗口会永久取消相关的在途凭证，重新启用后需重新签发。停用人员和重置口令会使旧会话和绑定它的凭证失效。用 `session-history` 查看身份历史，用 `cleanup` 移除过期的认证失败计数，用 `inspect` 离线检查审计链。审计链可识别断链和单条内容变动，其信任边界为本机登记主机和安全保存的历史副本。

## 办理规则

- 会话有效期为一小时。授权确认、关键凭证操作和回执导出要求本会话在最近三分钟内核验口令。连续核验失败会暂时冻结同一身份的核验，窗口确认及签发操作使用已认证的各自会话。
- 授权针对一个案件、一个实名代理员及明确的办理种类，最长三十天。企业负责人撤权后，代理员失去对当前案件的查询和办理权，仍能查看此前本人办理的冻结回执。
- 新签发的单次凭证有效期上限十分钟，还受签发会话与代理授权期限约束。凭证绑定签发人和会话、材料版本、窗口及办理种类。开始下一阶段、材料更新或主动结案都会使旧版本凭证无法兑付。
- 同一人可以在原会话内按原请求编号重试签发。请求内容必须相同。若已用、过期或失效，重试只返回状态。窗口在相同经办身份、窗口、确认编号和凭证下重试，会取得同一冻结回执。
- 回执记录当时的提交主体、经办主体、受理材料与阶段前后版本。企业和窗口机构的负责人或审计员按各自机构边界查看，代理员和窗口经办人只能查看本人形成的回执。机构的审计可见范围也按事发时的业务参与机构固定。

## 共同申请与联合委托

- 案件可由主办企业发起共同申请名单。名单含各参与企业及其份额（合计 100%）与委托所需赞成份额（1 至 100），版本化登记。新名单处于征询中时，当前各参与企业的负责人用各自的已核验会话逐一确认，全部确认后才生效并取代上一版本；主办方也可在生效前撤回征询。同一案件同时只允许一份征询中的名单。
- 联合委托由主办企业发起，面向一个实名代理员并明确办理范围与到期时间。邀请对名单内各企业可见。代理员接受后仍不可使用，须名单内企业负责人按本企业份额表态，未撤回赞成份额达到名单登记的赞成份额时委托才可用。同一家企业换负责人不增加票数，后一次表态只覆盖本企业原票；代理员身份不能代表任何企业投票。任何成员可随时撤回本企业的委托同意，也可重新赞成。
- 单家申请案件继续使用原单家授权规则。名单生效后的案件不再受理单家授权，旧单家授权或旧联合委托均不得用于新签发；只有主办企业负责人可不携带委托直接办理，其他参与方通过联合委托表决。
- 名单切换会终止上一名单下仍在途的联合委托，但退出企业的份额不会补算到新成员的票上。已签发的凭证在原有效期内、且在原签发名单下仍保有足够未撤回同意时照常兑现：退出本身不等于撤回同意；退出企业仍可撤回或恢复自己对尚未兑现的原委托的同意，撤回使赞成份额不足时凭证无法受理。已被窗口确认的凭证，事后再撤回同意，用原确认号仍取回同一张冻结回执。
- 回执的可见机构在签发时按当时名单冻结：原申请企业保留参与期间形成的全部回执，新加入企业只能看到加入后的受理记录，退出企业保留退出前的回执。凭证、案件工作清单和审计事件的可见范围同样按事发时的参与机构固定。
- 案件与企业工作清单通过 `joint` 区块区分状态：`roster_pending`（名单征询中）、`soliciting`（联合委托征询或赞成不足）、`active_mandate`（已有可用委托）、`legacy_only`（当前无可用委托，但上一名单的在途凭证仍可办理）、`no_mandate`（无委托且无在途旧凭证），并列出仍可兑现的旧凭证编号。


## HTTP 接口

请求和响应使用 UTF-8 JSON。会话凭据通过 `Authorization` 请求头的 Bearer 方式提供。身份成功结果位于 `data`，拒绝位于 `error` 并包含稳定错误代码与说明。需要正文的操作统一使用 POST 和 `application/json`。

| 方法与路径 | 业务参数 |
| --- | --- |
| POST `/v1/session` | `person`、`password` |
| GET `/v1/session`，GET `/v1/sessions` | 当前会话、本人活动会话 |
| POST `/v1/session/recheck`，`/v1/session/signout` | 口令复核使用 `password`，离开使用空对象 |
| POST `/v1/sessions/retire`，`/v1/session/password` | 本人会话 `id`，或 `current_password` 与 `new_password` |
| GET `/v1/desks` | 地区 `region` |
| POST `/v1/cases` | `id`、`title`、`region`、`document_digest` |
| GET `/v1/cases/{案件}` | 查看有权访问的案件 |
| POST `/v1/cases/{案件}/material`，`/v1/cases/{案件}/close` | 当前 `revision`，更新材料另传 `document_digest` |
| GET `/v1/work/enterprise`，`/v1/work/agency`，`/v1/work/desks` | 分页 `after`、`limit`，案件清单可筛 `phase` |
| POST `/v1/cases/{案件}/delegations` | `id`、`agent`、`scopes`、`expires_at` |
| GET `/v1/cases/{案件}/delegations`，`/v1/delegations/inbox` | 查看案件授权或待确认邀请，待确认支持 `after`、`limit` |
| POST `/v1/delegations/{授权}/accept`，`/v1/delegations/{授权}/revoke` | 确认用空对象，撤销需传 `reason` |
| POST `/v1/cases/{案件}/rosters`，GET `/v1/cases/{案件}/rosters` | 发起共同申请名单，或查看各版本名单 |
| POST `/v1/cases/{案件}/rosters/{版本}/confirm`，`/discard` | 参与企业确认名单，或主办方撤回征询 |
| POST `/v1/cases/{案件}/mandates`，GET `/v1/cases/{案件}/mandates` | 发起联合委托，或查看案件联合委托 |
| GET `/v1/mandates/inbox` | 代理员待接受的联合委托，支持 `after`、`limit` |
| POST `/v1/mandates/{委托}/accept`，`/consent`，`/withdraw` | 代理员接受、企业赞成或撤回（撤回需 `reason`） |
| POST `/v1/handoffs` | `request_id`、`case_id`、`desk`、`revision`，受托人另传 `delegation` 或联合 `mandate` |
| GET `/v1/handoffs/{凭证}`，POST `/v1/handoffs/{凭证}/cancel` | 查询或主动取消，取消使用空对象 |
| POST `/v1/desks/{窗口}/receive` | `confirmation_id`、`handoff_token` |
| GET `/v1/receipts`，GET `/v1/receipts/{回执编号}` | 可见回执支持 `after`、`limit`、`case` 和 `action` |
| POST `/v1/receipts/export` | `start`、`end`，可选 `case`、`action` |
| GET `/v1/audit` | 机构审计事件的 `after`、`limit` |

分页返回 `items` 和 `next_after`。导出的回执包使用左闭右开的时间范围，最长 31 天，每份最多 250 条。范围过大会返回明确拒绝，以便缩短时间或按案件导出。在本机用原签发密钥运行 `verify-bundle` 验证回执包签名。

## 窗口终端

运行 `python3 -m patent_gate.desk_client --help` 查看可用命令。客户端可登录、重新核验口令、登记案件、签发和接收凭证，以及查询身份和回执。为每个操作者选择独立的会话文件。口令由终端交互输入。签发结果中的凭证写入独占文件，标准输出只显示凭证状态。若会话或凭证文件已存在，客户端会保留该文件并要求选择新的路径。

## 备份和恢复

`backup` 可将活动数据库备份至新的本机文件，`verify-backup` 核对数据库结构、引用、审计链和文件摘要。恢复从归档文件生成新的数据库文件，保留案件与冻结回执，同时作废归档中所有旧会话、待确认或已生效的代理授权及在途凭证。人员身份须经登记员重新核对、重置口令及启用，企业须重新授予所需代理权。原快照仍可独立核验。
