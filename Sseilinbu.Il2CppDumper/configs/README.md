# Sseilinbu.Il2CppDumper 版本配置

本目录存放每个客户端版本的专属数据（函数地址、结构体偏移、常量）。
代码中不得出现针对具体版本的分支。

## 规则

- 文件名：`<版本>.json`，版本号与客户端 build id 一致，
  例如 `CNRELWin7.2.0.json`。
- 格式：以 [`schemas/config.schema.json`](../../schemas/config.schema.json) 为准；
  设计说明属于本地开发资料，不随仓库发布。
- `game_version` 必须与文件名（去掉 `.json`）完全一致。
- 只提交配置，不提交从客户端提取的任何二进制或文本资源。
- 配置中的路径一律相对游戏根目录，不得写入本机绝对路径。

## 新增版本

1. 复制最接近版本的配置作为起点；
2. 更新 `game_version`、`captured_at` 与所有随版本变化的地址 / 偏移；
3. 用 Schema 校验（P1 提供 `sseilinbu-il2cpp config validate`）；
4. 在提交信息中写明来源版本与抓取方式（不含敏感信息）。

## 当前状态

P0 阶段没有配置文件；P1 迁移上游后补齐第一批样例并定稿字段。
