# 赶集接访材料核验台

摊位先匿名登记咨询类别，居民之后用自己的已登记身份认领咨询。居民在本机计算材料摘要，并决定由哪位经办人、在何时之前核验哪一项材料。跨岗位经办人核验本人当前权限后只看到所分派的摘要。协调员查看材料进度，在必需项目全部核验后出具签章凭据。用途限于材料核验和进度证明，房屋审批、规划与选址另有线下流程。

## 启动和管理员操作

需要 Python 3.11 和 SQLite 3.35 以上版本。本项目只使用标准库，从项目根目录运行。

```sh
python3 -m unittest discover -s tests -v
python3 -m compileall -q marketdesk tests
python3 -m marketdesk demo
python3 -m marketdesk initialize
python3 -m marketdesk create-key
python3 -m marketdesk serve
```

演示使用合成登记，通过真实回环接口完成匿名认领、三类核验、签章、图纸补正和第二轮签章，并核对旧凭据。演示还合成两项均已结束但只有一项实际打开的授权，走完披露核对的两人确认，区分已打开、撤回后未披露和跨截至时刻无法判定，再核对更正说明与历史引用。临时数据会随演示结束清理。服务默认只监听 `127.0.0.1:8071`。用 `--db` 与 `--key` 分别指定数据库和签章文件。服务信任本机管理员、系统时钟和独占文件，生产部署的实名审核和纸质原件核验由已获授权的现场流程承担。

管理员用 `import-registry` 导入权限为 `0600` 的 UTF-8 JSON。对象可含 `offices` 和 `people` 两组数组，每组至多 80 项。任何登记错误会使整份导入回滚。

| 登记项 | 字段 |
| --- | --- |
| 机构 | `code`、`name`、`area` |
| 人员 | `code`、`name`、`role`、初始 `password`，工作人员另含 `office` |

岗位含居民 `resident`、接访人员 `stall`、协调员 `coordinator`、审计员 `auditor`，四类核验员岗位分别为 `registrar`、`surveyor`、`design_reader`、`safety_reader`。每位核验员只能承担一个材料类别。居民不属于机构，只有同服务片区的核验机构和案件归属机构可形成授权。内部标识为 3 至 64 位小写字符，首位为英文字母。

用 `set-status` 停用或恢复登记人和机构，用 `reset-password` 在本机终端重置口令。停用时旧会话和受影响的待用披露权限会终止，重新启用后须重新登录和授权。已签结论仍可查证。`clean` 清理过期的登录失败记录和授权。`registry-report` 查看指定机构的账号与暂停影响，用 JSON 文件传入 `office`，人员报告另支持 `active_only`、`limit` 和 `after`。

## 居民终端

运行 `python3 -m marketdesk.terminal --help` 查看终端操作。每人以独占会话文件登录，口令由交互终端输入，不用命令行传递。登记成功后的作业可用 `call` 传递 JSON 文件或标准输入。

- 接访员使用 `print-card` 将认领卡写入新的独占文件。卡值不显示在标准输出。居民用 `claim-card` 认领。更正未认领咨询时可以带原卡使用 `replace-card`，原卡随即失效。
- `mark-material` 在本机读取材料并计算 SHA-256，服务器所需字段只有摘要。原件应由提交者或核验人按线下协议保管。
- `save-evidence` 将签章或审计片段保存到独占文件，可由登记方使用原签章配置执行 `verify`、`verify-export` 或 `verify-disclosure`。披露核对说明用 `save-evidence view-disclosure` 另存，文件只含说明正文与签章。
- 结束终端操作可用 `logout`，还可重新核验口令或更改自己的口令。会话有效期一小时，关键操作要求本会话在最近四分钟内再次核验口令。

## 业务生命周期

咨询卡有效七天，须与已登录居民身份一起使用。认领转成正式核验申请，使用过的卡无法被其他居民再次认领。已认领后，原接访员的咨询清单仅显示类别和状态。应用不保存身份证号、家庭住址或材料原文。

材料类别包括住户 `household`、地点 `site`、图纸 `drawing` 和安全材料 `safety`。合成原址加层 `extension` 需要住户、图纸和安全材料，原址重建 `rebuild` 需要住户、地点和安全材料，另行选址 `relocation` 需要住户、地点和图纸。授权最长 48 小时。核验员只有打开有效授权后才能提交结论，不能代居民转交本人的范围。居民可在结论形成前撤回，核验员也可退回未完成授权。

居民替换一项材料后，只终止该项旧版本的待用权限。其他类别已有结论保持有效。形成签章后需先开始一轮补正，之前签过的凭据保留原内容并显示历史状态。协调员不能读取摘要，审计可以按本机构参与过的事实查看事件或核对签章片段。

## 披露核对

居民可就本人的一项授权和一个左闭右开时间范围（最长 31 天）申请披露核对，取得可签章核对的说明。核对申请不停止案件的普通办理：核验、补正和签章仍按既有流程进行。

流程固定为同一次申请、同一范围的两人确认：居民用 `request-disclosure` 发起；受理案件的协调员用 `confirm-disclosure` 核对授权状态与范围；实际参与披露的机构（即授权上的核验机构）审计员用 `attest-disclosure` 只核对本机构记录中的打开、退回、结束和结论事实；最后由协调员用 `issue-disclosure` 出具说明。协调员不能跨案件机构确认，审计员不能跨机构确认，其他居民不可见。

说明只包含该项授权在所选范围内的事实，不含口令、其他居民、材料摘要或机构完整审计流，并区分四类结论：

| 结论代码 | 含义 |
| --- | --- |
| `no_open_recorded` | 范围内未记录到授权打开 |
| `opened_within_validity` | 授权有效期内已记录打开 |
| `withdrawn_requests_not_disclosed` | 授权被居民撤回，撤回后的请求未获披露 |
| `indeterminate_at_cutoff` | 范围截止晚于说明截至时刻，当日无法从现有记录判定 |

每份说明都带有限制声明：本系统不登记被拒绝的打开尝试，记录缺席不能证明从未发生请求。说明标出 `cutoff`（截至时刻）与 `window_complete`；若出具前授权换版或结束，仍按原范围查历史，并通过 `subsequent_change` 和 `changed_fields` 标出后续变化。已出具的说明可随原答复用 `view-disclosure` 再次查看；更正须重新发起申请并引用原说明编号（`supersedes` 与 `reason`），新说明的 `difference` 写清窗口、授权状态、结论及新增事实的前后差异，原说明保留且状态变为 `superseded`。审计确认后若范围内出现新的打开、退回或结论，出具前必须重新确认；授权撤回等结束事件通过后续变化标记反映。

## 接口约定

本机回环 API 接收 UTF-8 JSON。POST `/v1/session` 提交 `code` 和 `password`，后续在 Bearer 请求头中带会话凭据。POST `/v1/recheck` 接收 `password`，POST `/v1/change-password` 接收 `previous` 和 `new`。所有日常办理统一 POST `/v1/call`，顶层含 `action`、`request` 和 `body`。成功在 `data` 中返回，失败在 `error` 中返回稳定代码和值。已生效的写入可由同一身份使用原请求编号及原内容取得原结果。授权打开等敏感读取会重新验证当前权限，历史成功结果不重新授予敏感读取权。所有时间为 UTC Unix 秒，期限采用左闭右开区间。

| 业务操作 | 正文字段 |
| --- | --- |
| `record-consultation` | `code`、`topic` |
| `revise-consultation` | `consultation`、`topic`、`previous_card` |
| `view-consultation`、`discard-consultation` | `consultation` |
| `list-consultations` | 可选 `state`、`after`、`limit` |
| `claim-consultation` | `consultation`、`claim_card` |
| `attach-material` | `case`、`version`、`category`、`digest` |
| `grant-review` | `case`、`version`、`category`、`reviewer`、`permission`、`expires` |
| `revoke-review`、`open-review` | `permission` |
| `return-review` | `permission`、`reason`，原因可选 `temporary_absence`、`conflict_declared`、`incorrect_routing` |
| `enter-finding` | `permission`、`digest`、`result`、`reason` |
| `close-case`、`reopen-case` | `case`、`version` |
| `issue-certificate` | `case`、`version`、`certificate` |
| `view-certificate` | `certificate` |
| `view-case` | `case` |
| `case-timeline` | `case`，可选 `kind`、`category`、`after`、`limit` |
| `compare-cycles` | `case`、`from_cycle`、`to_cycle` |
| `list-cases`、`coordinator-queue` | 可选 `after`、`limit` 及所需状态筛选 |
| `list-permissions`、`list-findings`、`list-certificates`、`reviews-due` | 按相关办理体及游标分页，其中核验到期列表用可选 `seconds` |
| `request-disclosure` | `check`、`permission`、`window_start`、`window_end`，更正时另附 `supersedes`、`reason` |
| `confirm-disclosure`、`attest-disclosure` | `check` |
| `issue-disclosure` | `check`、`statement` |
| `view-disclosure` | `statement`；`list-disclosure` 支持可选 `state`、`case`、`after`、`limit` |
| `staff-list`、`view-audit`、`export-audit` | 名册使用 `office`，审计使用分页字段，导出使用 `start`、`end` 及可选 `case` |
| `whoami`、`signout`、`sessions`、`retire-session` | 会话列表允许 `limit`，停用另一会话使用 `session` |

核验通过用 `verified` 和 `source_confirmed`，需补正用 `needs_correction` 并附 `document_unreadable`、`identifier_disagrees` 或 `signature_absent`。等待清单对本机构的待办理申请按游标查询，可选 `status` 和 `overdue`。它不包含居民的材料摘要。`reviews-due` 只返回本人有权处理且即将到期的授权。

## 离线复核

`inspect` 校验审计链、材料序列、授权事实、披露核对说明和签过的凭据引用。`archive` 将活动数据复制到一个新的独占 SQLite 文件，校验通过才公开副本路径。`inspect-archive` 用原签章配置复核副本，不把副本当活动服务。审计导出受本机构权限和所选开始、结束时间限制，最长 31 天，每份最多 180 项，可用 `verify-export` 对照仍持有的审计记录。`verify-disclosure` 用原签章配置核对居民披露核对说明的签章、来源及当前是否已被更正。签章密钥只由登记方保管。
