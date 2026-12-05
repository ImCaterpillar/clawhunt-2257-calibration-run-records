# 校准运行接口验收记录

验证环境为 macOS、Python 3.12、PostgreSQL 16.2、Uvicorn 回环 HTTP 和 SeaweedFS 4.56 回环 HTTPS S3。认证和业务数据均使用虚构夹具。测试全程打开 TLS 证书验证，客户端信任测试夹具临时生成的证书。

| 原验收 | 实测结果 | pytest 用例 |
| --- | --- | --- |
| 无服务令牌调用 POST 登记返回 401 | 无令牌、错误令牌、普通人员令牌及错误授权格式均得 401。有效服务令牌缺创建权限得 403。PostgreSQL 和对象桶均无新增。 | `test_pipeline_requires_service_token_before_payload` |
| 获取报告下载链接后审计日志新增一条记录 | 签名 URL 有效期 3600 秒。真实 HTTPS 签名 GET 为 200，内容 SHA-256 与上传一致，未签名 GET 为 403。签发后 PostgreSQL 审计从 0 到 1。强制审计事务失败时端点返回 503，响应无链接。 | `test_private_s3_download_one_committed_audit`、`test_audit_database_failure_withholds_link` |
| review 未填说明返回 422 | 缺少说明、只含空白均得 422，原状态为 succeeded，审计层无新增。三种有效决定各自持久化，两个并发复核仅一条落库。 | `test_review_missing_note_http_422_leaves_run_unchanged`、`test_supported_review_decisions_persist_once`、`test_two_reviewers_commit_a_single_decision_and_audit` |

登记、列表、详情和复核还覆盖组织与站点隔离、列表时间区间、分页与软删除、同 ID 六路并发幂等、三种复核决定、脱敏规则、影子结果保留。PostgreSQL 查询验证业务表 23 个字段和三种 JSONB 字段。两次迁移升降无漂移，存在运行和审计时回退会安全停止。

从仓库根目录安装 `requirements.txt` 后，配置可执行程序的绝对路径，再运行 `PG_BIN=/path/to/postgresql16/bin CAL_S3_PROOF_SERVER=/path/to/weed python run_proof.py`。
