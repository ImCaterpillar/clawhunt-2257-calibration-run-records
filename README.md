# 校准运行及报告接口

`cal_run` 按组织、站点保存一次校准的类型、数据来源、SHA-256、配置、代码版本、对照指标、推荐、报告引用与复核。三种类型是 `health`、`match`、`both`。记录带统一审计字段。报告正文只在配置的客户自有 HTTPS S3 桶中保存，数据库保存报告 UUID、格式和 SHA-256。

## API

前缀为 `/api/admin/calibration/runs`，列表与登记请求直接使用此前缀。

| 路由 | 权限和结果 |
| --- | --- |
| `POST` 前缀 | S2-IAM 验证的服务令牌和 `calibration.run.create`。成功创建 201，更新或重读同一已完成提交 200。无服务令牌 401，服务令牌缺权限 403。 |
| `GET` 前缀 | `calibration.run.read`。按 `kind`、`status`、`from_at`、`to_at` 过滤。结果 `{items, next_offset}`。`limit` 默认 50、最高 100，`offset` 默认 0。 |
| `GET /{id}` | `calibration.run.read`；返回当前组织、站点的完整记录，不含对象签名。 |
| `GET /{id}/report` | `calibration.run.read`；首先确认对象存在，生成 3,600 秒 S3 签名，提交一条取件签发审计，再返回 `{download_url, expires_in, expires_at}`。暂无报告或越界记录 404。 |
| `POST /{id}/review` | 已登录人员需 `calibration.run.read`，同时有工作台 `calibration.run.review` 或已有的 `calibration.version.approve`。接收 `review_decision`（`adopt`、`partial`、`reject`）和必填的 `review_note`。 |

列表按创建时间、记录 ID 降序。时间入参是带时区的 ISO 8601，区间左闭右开。运维角色缺少具体权限时返回 403。请求不会指定操作者、组织、站点或对象地址，这些由 S2-IAM 会话和服务端配置提供。

流水线以 `Content-Type: application/json` 发出请求。必填字段是 `kind`（`health`、`match`、`both`）、`dataset_type`（`synthetic`、`pseudonymized`）、`dataset_hash`（64 位小写十六进制 SHA-256）、`code_version` 和 `status`（`running`、`succeeded`、`failed`）。`config`、`metrics_summary`、`recommendations` 接受 JSON 对象，省略时为空对象。调用者可带 UUID `id`，运行发起人和组织站点取自 S2-IAM。下游报告 UUID `report_file_id` 由服务生成并随运行返回。

报告字段为 `report: {format, content_base64}`，格式包含 `html`、`json`、`csv` 和 `parquet`，正文上限 2 MiB。成功运行必须有报告，失败和运行中可以先登记。流水线重试时应持久保留 `id`。同一标识可把 `running` 更新为 `succeeded` 或 `failed`，重放同一已完成内容不会重复生成对象。数据来源、版本、配置和已经附上的报告保持首次值。名称、地址、电话号码等数据须先由源业务脱敏。服务检查手机号、信用代码、邮箱和联系人 HMAC 名册命中，并拒绝未知的数据类型和无效报告。服务令牌在读取请求体前确认。

复核只作用于 `succeeded`。说明去除首尾空白，空或缺省得到 422。成功时更新为 `reviewed`，记录经办人员、说明、时间与决策，并写复核审计，重复复核为 409。`archived` 保留给宿主运行记录管理。复核记录和权重生效分别由校准记录服务与权重审批工作流处理。

## 宿主接线

独立测试数据库使用 `CAL_RUN_DATABASE_URL`。集成到现有 Alembic 链时，把 `2257_calibration_runs` 的 `down_revision` 接到宿主对应迁移头。修订保存独立的建表定义，回退要求先导出已有运行记录和审计历史。

在 FastAPI 挂载 `build_router(CalibrationService(engine, store, names), resolve_actor)`。`resolve_actor` 从 S2-IAM 返回已经认证并确定授权站点的 `Principal`，包含操作者 UUID、组织 UUID、站点 UUID、分配的权限点和 `credential_type`（`service` 或 `person`）。读取、列表和取报告需要 `calibration.run.read`。登记需要流水线有效服务令牌和 `calibration.run.create`。拥有创建点的数据管理员登录态属于 `person`，可以读取同组织站点的记录。

#2246 已有权限映射可直接启用。真人运营主管使用 `calibration.run.read` 加 `calibration.version.approve` 进行运行复核，#2263 工作台接入时设置 `reviewPermission` 为 `calibration.version.approve`。数据管理员默认拥有读、创建和版本管理，集团管理层默认只有读，系统管理员默认无校准权限。宿主若已单独启用运行复核点，也可把同站点已授权复核人员的服务端权限和工作台的 `reviewPermission` 同时映射为 `calibration.run.review`。运行复核与权重审批各自调用不同端点。

复用 #2246 的存储和文件检查。部署从环境传入 `CAL_OBJECT_ENDPOINT_URL`、`CAL_OBJECT_REGION`、`CAL_OBJECT_BUCKET`、`CAL_OBJECT_ACCESS_KEY_ID`、`CAL_OBJECT_SECRET_ACCESS_KEY`。临时凭据可用 `CAL_OBJECT_SESSION_TOKEN`，私有证书链通过 `AWS_CA_BUNDLE`。对象地址来自运行的组织、站点、报告 UUID 和格式，统一在 `calibration-artifacts/` 前缀下。部署管理员配置并回读专用无公开读取的桶及 180 天策略，应用服务连接已有桶。`NameHashes` 从宿主可信的脱敏联系人 HMAC 名册和环境密钥构造。生产环境凭据、联系人名册、证书和对象存储访问按宿主的已有配发流程提供。

`cal_run_audit` 保存取件签发与复核事件，事件列含组织、站点、经办人、运行 ID、报告 ID 和时间。宿主审计系统可消费这些事务记录。签名参数、报告内容和输入原文不会进入审计。下载链接响应及对象明确使用 `no-store`，支持 `Content-Disposition: attachment`。S3 已成功且数据库提交失败时，流水线保留原 `id` 和报告字节重试，按确定的对象 ID 回读并校验摘要。失去关联的对象仍由专用桶保留策略处理。

与 #2216/#2228 对接时以 `cal_run.id` 作为权重 `calibration_run_id`；`recommendations.health`、`recommendations.match` 分别提供 `weights`、`thresholds`、`missing_policy`。#2228 的 `load_run` 从同作用域已完成记录提取所需种类，并校验该条候选是否可用于提交；权重校验及激活仍走审批服务。#2222 的同组织影子结果追加到 `metrics_summary.shadow_runs[version_id]`，流水线完成时保留这部分。校准记录列表和详情可直接对应 #2263 的 `items`、`metrics_summary` 和 `review_note`，报告 URI 使用 `download_url`。

## Mac 复验

### 快速验收

安装 `requirements.txt` 后执行 `python -m pytest -q test_portable_review.py`。三个 FastAPI TestClient 用例使用虚构身份和本地替身，可复查无服务令牌的 401、缺失或空白说明的 422，以及取件签发只生成一次针对当前运行与报告的审计写入。快速测试无需额外的数据库或对象存储程序。下面的完整复验还检查真实事务提交、对象签名往返和迁移。

### 完整复验

需要 Python 3.11+、PostgreSQL 16 命令行工具、OpenSSL、SeaweedFS 4.56。测试在独立 PostgreSQL Unix socket、回环 FastAPI HTTP 和回环真实 HTTPS S3 上运行。IAM 和报告内容使用虚构夹具。

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
PG_BIN=/path/to/postgresql16/bin CAL_S3_PROOF_SERVER=/path/to/weed python run_proof.py
```

| 题面验收 | 实际验证 |
| --- | --- |
| 无服务令牌登记返回 401 | `test_pipeline_requires_service_token_before_payload`，缺失或错误令牌及普通人员令牌均 401，数据库和桶均无新增。 |
| 获取报告下载链接新增一条日志 | `test_private_s3_download_one_committed_audit`，实际签名 HTTPS 对象读取 200，去掉签名返回 403。`X-Amz-Expires=3600`，审计计数从 0 到 1。插入故障另测得 503 且没有返回链接。 |
| 复核未填说明返回 422 | `test_review_missing_note_http_422_leaves_run_unchanged`，不填、只填空白均 422，记录状态及审计保持原值。 |

另外复验三种复核决定、站点隔离、列表范围、脱敏命中、同 ID 并发、原影子摘要保留与两轮迁移。`test_cal_run_handoff.py` 核对真实数据库字段、四个默认角色、并发复核只提交一次和有记录时安全停止迁移回退。完整结果在 `evidence/pytest.log`，签名往返回执在 `evidence/storage-roundtrip.json`。
