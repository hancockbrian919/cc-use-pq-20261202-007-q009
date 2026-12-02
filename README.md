# 协作影视材料安全传交

高校可把作品、实践报告和创作附件冻结成版本，再给外部专家授权访问其中一部分材料。作品从本机分块上送和取回。网络断开后，客户端根据已确认的字节位置恢复，并核对本机前缀。授权撤回、到期或凭据轮换会停止尚未完成的传输，已经生成的历史回执仍可查。

服务使用 Python 3.11、SQLite 和 TLS 1.3，仅监听 IPv4 回环。运行、构建、测试和合成演示无需下载安装依赖。测试及演示调用预装 OpenSSL 生成临时证书。

```sh
python3 -m unittest discover -s tests -v
python3 -m compileall -q reviewlink tests
python3 -m reviewlink demo
```

演示用合成作品、实践报告和一套临时凭据，经过真实回环 TLS 上送和冻版。它演示作品续传实收、另一项材料撤权后停止，以及退出前复核历史回执和导出。

## 本机管理

使用 `python3 -m reviewlink --help` 查看入口。用 `new-secret` 创建审计专用的二进制密钥。管理配置文件由当前系统账户独占，包含端口 `port`、数据库 `database`、审计密钥 `audit_key`、服务器证书 `certificate` 和 TLS 私钥 `tls_key`。相对路径以配置文件所在目录为准。服务器证书须包含 DNS 名称 `reviewlink.local`。客户端需要领取该服务的信任证书。

在管理入口 `admin --config` 下，`initialise` 初始化数据库，`provision` 签发并登记接入文件，`serve` 先对账再启动。角色为 `publisher`、`reviewer` 或 `auditor`。也可用 `enroll` 导入机构、角色、节点编号与 32 字节 Base64 凭据，使用 `change` 停用、恢复或轮换节点凭据。`peers` 检查登记的角色、代次和已发授权数量。

密钥、客户端配置、材料与收件输出应放在由当前系统账户控制的私有目录。SQLite 库和审计副本包含业务原文和接入凭据，交给本地管理员保管。签章核验需原审计密钥与对应数据库。保存文件的命令拒绝覆盖已有内容。

## 上送、授权和实收

客户端使用 `peer --config`。普通操作用 `call` 提交操作名、办理编号和私有 JSON 正文文件。也可从标准输入读取。材料、回执和导出支持保存到指定私有文件。

| 工作阶段 | 操作 |
| --- | --- |
| 发布 | `create-release` 登记申请和版本，`upload` 声明并分块上送文件，`release-readiness` 检查是否齐备，`seal-release` 冻结清单 |
| 授权 | `issue-grant` 以版本、评阅人、材料列表和开始/结束时间登记授权，`view-grant` 查看有效范围，`revoke-grant` 撤回 |
| 实收 | `receive` 用指定授权、材料与传输编号办理，原号支持断线恢复，`delivery-status` 查看已确认位置，`abandon-delivery` 停止未完成传输 |
| 核对 | `export-manifest-scope` 保存授权清单，`view-receipt` 取已办回执，`receipt-index` 分页查看，审计员可用 `export-receipts` 和 `export-trace` |
| 运行 | `delivery-summary` 核对已办和待办授权，`stalled-deliveries` 查看超时或停滞，`close-release` 停止整个版本继续传输 |

时刻用 UTC Unix 秒表示。时间范围包含起点，截止时刻失效。新办理采用新的请求信封，适用的业务操作可以用原编号和正文重试。下载使用 32 KiB 块、SHA-256 核对及独立确认。服务收到最后一块的确认后还需要对方提交整件摘要才能签发实收回执。客户端将已保存但尚未确认的块按原号重新请求。本机前缀损坏会保留现场，需要重新办理。撤权影响之后的发送和确认，已安全送达对方的内容属于历史事实。

管理员可使用 `verify-receipt`、`verify-scope`、`verify-export`、`verify-trace` 及 `verify-received`。后者还能比较实际落盘材料。用 `inspect` 检查块、范围、实收及日志完整性，再按需用 `checkpoint` 生成 SQLite 审计副本并冻结摘要及日志头。`verify-checkpoint` 检查副本和原签章；`certify-checkpoint` 为当前通过核对的副本重新生成签章。

## 职责位置

`reviewlink/protocol` 负责 TLS、消息认证与安全文件。`reviewlink/domain` 管理版本清单、授权、数据块传输和审计事实。`reviewlink/application.py` 协调业务和数据库事务。`reviewlink/transfer_client.py` 处理本机上送、续传核对和落盘。`reviewlink/verification.py` 核对收到的文件、原回执和授权清单。
