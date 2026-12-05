# linux-policy-routing-state-validator

离线策略路由状态机与持久化快照比较器，用于复现和诊断迁移后遗留 `ip rule`、FWMark、多路由表重叠、已建立连接缓存旧表 ID、规则晚到、Mark 复用和表删除竞态。

## 安全边界

本项目只处理 JSON 输入和内存状态：

- 不执行 `ip`、`iptables`、`nft`、`sysctl` 或任何网络管理命令。
- 不调用 Netlink、socket、`route`、`ip rule` 或内核路由接口。
- 不修改主机真实规则、路由表、路由、连接跟踪或网络接口。
- CLI 只读取场景/快照 JSON，并可把报告或差异写到用户指定文件。

因此它是验证、回放和恢复顺序规划工具，不是真实路由器配置工具。输出中的 `rule_delete`、`table_delete`、`connection_cache_invalidate` 等均为模拟恢复动作。

## 运行环境

- Python 3.8.2 及以上版本。
- 仅使用 Python 标准库，无第三方依赖。
- 在仓库根目录运行：

```bash
python -m unittest -v
python -m policy_routing demo
python -m policy_routing validate examples/migration_scenario.json --output /tmp/policy-report.json
python -m policy_routing compare old-snapshot.json new-snapshot.json --output /tmp/snapshot-diff.json
```

也可以直接运行内置示例并查看完整 JSON：

```bash
python -m policy_routing demo
```

## 场景输入

`examples/migration_scenario.json` 是一个覆盖全部核心竞态的示例。顶层结构如下：

```json
{
  "cache_mode": "sticky",
  "initial": {
    "rules": [],
    "tables": [],
    "connections": []
  },
  "events": [],
  "traffic_samples": [],
  "desired_snapshot": {},
  "persisted_snapshot": {}
}
```

### Rule

| 字段 | 含义 |
| --- | --- |
| `id` / `rule_id` | 规则唯一标识 |
| `priority` | `ip rule priority`，数值越小越先匹配；同优先级按 `id` 稳定排序 |
| `table` / `table_id` / `lookup` | 命中后查询的路由表 ID 或名称 |
| `fwmark` | 内核 FWMark 选择器 |
| `mark` | `fwmark` 的兼容别名；两者同时存在且不一致时以 `fwmark` 为准并记录告警 |
| `ingress_interface` / `iif` / `interface` | 入接口选择器 |
| `egress_interface` / `oif` | 出接口选择器 |
| `source_prefix` / `source` | 源地址前缀 |
| `destination_prefix` / `dst` | 目的地址前缀 |
| `enabled` | 是否启用 |
| `tags` / `metadata` | 遗留、迁移、恢复等诊断标记 |

### Table 与 Route

- 表字段：`id`、`name`、`routes`、`tags`。
- 路由字段：`destination`（CIDR，如 `10.10.0.0/16`）、`next_hop`/`via`/`gateway`、`interface`/`dev`/`device`、`metric`、`route_id`。
- 选路顺序：目的地址最长前缀匹配优先；前缀长度相同时 `metric` 小者优先；再相同则按输入顺序稳定选择。

### Traffic Sample

常用字段：`id`、`destination`、`source`、`mark`、`fwmark`、`interface`、`ingress_interface`、`egress_interface`、`connection_id`、`connection_state`、`cached_table`、`cached_rule_id`、`cached_mark_generation`、`expected_table`、`expected_next_hop`、`expected_interface`。

`interface` 默认表示入接口；规则的 `iif` 可用它匹配。路由结果中的 `interface` 是选出的出口接口。

### Event 与时间点

支持事件：

- 规则：`rule_added`、`rule_upserted`、`rule_updated`、`rule_deleted`、`rule_removed`、`rule_rollback`。
- 表：`table_added`、`table_upserted`、`table_deleted`、`table_removed`。
- 路由：`route_added`、`route_updated`、`route_removed`、`route_deleted`。
- 连接缓存：`connection_seen`、`connection_established`、`connection_cached`、`connection_invalidated`、`cache_flushed`。
- 回滚：`rollback_last`，或调用 `PolicyRoutingStateMachine.rollback_last()`。

样本可用 `at_step` 声明评估时点：

- `at_step: 0`：处理任何事件之前。
- `at_step: N`：处理完第 `N` 个事件之后。
- 省略 `at_step`：所有事件处理完成后评估。

这使“规则晚到”可以被精确回放：同一个 Mark 的样本可分别在新规则到达前后评估。

## 有效表和下一跳计算

每个样本同时计算两条决策链：

1. **当前策略链**：按优先级遍历启用规则，匹配 Mark/FWMark、接口和前缀；命中后在规则指定表中做最长前缀选路。
2. **连接缓存链**：若样本关联 `established` 且有效的连接缓存，默认 `cache_mode="sticky"` 会继续使用缓存中的旧表 ID；随后在该表中重新计算当前路由和下一跳，并检查缓存是否过期。

结果中的关键字段：

- `effective_source`：`policy_rule`、`connection_cache` 或 `none`。
- `effective_table`、`effective_next_hop`、`effective_interface`：最终模拟转发结果。
- `policy`：不考虑连接缓存时的规则和路由决策。
- `cache`：连接缓存快照及代次。
- `path`：输入、规则匹配、缓存覆盖、表内选路、转发决策的完整路径。
- `issues`：`cached_rule_deleted`、`mark_generation_mismatch`、`cached_table_deleted`、`dangling_rule_table_deleted`、`cached_route_drift` 等。
- `status`：`ok`、`stale_cache`、`wrong_table`、`wrong_next_hop`、`wrong_interface` 或 `error`。

`cache_mode="revalidate"` 时忽略旧缓存，总是按当前规则重新选路并刷新缓存，可用于验证恢复后的状态。

### Mark 复用

状态机为每个数值 Mark 维护单调递增的 generation，并记录每条规则写入时的 generation。同一 Mark 从旧表规则切换到新表规则后：

- 新连接按当前最高优先级规则进入新表。
- 旧 established 连接在 sticky 模式下仍保留显式缓存的旧表 ID。
- 结果标记 `mark_generation_mismatch`，避免把旧缓存静默解释成新表。
- 显式失效连接缓存或切换到 `revalidate` 后，流量重新进入新策略。

### 表删除竞态

删除表时不会自动删除引用它的规则或连接缓存，而是记录：

- `referencing_rules`
- `affected_connections`
- 删除步骤和被删除表快照

因此可以输出两类错误路径：

- 新样本命中仍指向已删除表的规则：`dangling_rule_table_deleted`。
- 已建立连接仍缓存已删除表：`cached_table_deleted`。

## 报告内容

`validate` 输出的报告包含：

- `sample_results`：每个流量样本的有效表、下一跳、接口、路径和问题。
- `error_paths`：硬错误或期望不匹配的错误路径。
- `stale_cache_paths`：缓存仍可用但存在陈旧标记的路径。
- `residual_rules`：残留规则及其原因，例如引用已删除表、带 `legacy/migration` 标签、不存在于期望快照、仍存在于持久化旧快照。
- `recovery_order`：带阶段和顺序的恢复计划。
- `snapshot_diffs`：初始→最终、期望→最终、持久化→最终三组快照差异。
- `race_findings`：表删除竞态和 Mark 重叠等状态机发现。

恢复顺序遵循以下依赖关系：

1. 持久化回滚快照。
2. 识别受影响样本和连接。
3. 先补齐/修正期望表、路由和规则，避免规则晚到窗口。
4. 删除残留规则；规则必须先于其引用表被清理。
5. 失效受影响连接缓存，迫使 established 流重新按新规则选路。
6. 清理旧表路由并删除无引用旧表。
7. 重放样本并比较持久化/期望快照。
8. 验证失败时按“表和路由 → 规则 → 缓存失效”的顺序回滚。

## 持久化快照比较器

快照是普通 JSON，可包含 `rules`、`tables`、`routes`、`connections`。比较器会稳定排序、归一化领域默认字段，并输出新增、删除和字段级变更：

```python
from policy_routing.snapshot import SnapshotComparator, load_snapshot, save_snapshot

before = load_snapshot("persisted.json")
after = load_snapshot("runtime.json")
diff = SnapshotComparator().compare(before, after)
save_snapshot("snapshot-diff.json", diff)
```

`save_snapshot` 使用同目录临时文件和 `os.replace` 原子写入；它只写本地 JSON 快照。

## 编程接口

```python
import json
from policy_routing.engine import run_scenario
from policy_routing.report import build_report_from_run

with open("examples/migration_scenario.json", encoding="utf-8") as handle:
    scenario = json.load(handle)

run = run_scenario(scenario)
report = build_report_from_run(run)

for sample in report["sample_results"]:
    print(sample["sample_id"], sample["status"], sample["effective_table"], sample["effective_next_hop"])

print([rule["rule_id"] for rule in report["residual_rules"]])
print([(action["order"], action["action"]) for action in report["recovery_order"]])
```

也可以直接使用 `PolicyRoutingStateMachine`：

```python
from policy_routing.engine import PolicyRoutingStateMachine

machine = PolicyRoutingStateMachine.from_dict(scenario)
machine.apply_event({"type": "rule_deleted", "rule_id": "legacy-fwmark-100"})
result = machine.evaluate_sample({
    "id": "flow-1",
    "destination": "10.10.1.20",
    "fwmark": 100,
    "connection_id": "conn-1",
    "connection_state": "established",
})
```

## 测试覆盖

`tests/test_policy_routing.py` 和 `tests/test_cli.py` 覆盖：

- 多表重叠、规则优先级、最长前缀和 metric 决胜。
- Mark/FWMark 别名、接口选择器和 IPv4 CIDR 匹配。
- 规则晚到及 `at_step` 事件重放。
- Mark 复用 generation、新连接走新表、旧连接保留旧缓存。
- 规则删除后 established 连接仍缓存旧表，显式失效后重新选路。
- `sticky` 与 `revalidate` 缓存模式。
- 表删除竞态、悬空规则、缓存表缺失和恢复顺序。
- 规则删除回滚、显式 `rule_rollback` 事件和表删除回滚。
- 快照字段差异、路由复合键、JSON 原子持久化和 CLI 命令。
- 内置迁移示例端到端报告。

## 建模说明

该工具按题目要求对事故语义做确定性建模：连接缓存可以在规则删除后继续提供旧表 ID，而表删除和 Mark 复用会被显式标记。真实 Linux 内核的路由缓存、连接跟踪、规则查找失败回退和缓存失效时机可能随内核版本、`fib`/`nft`/`conntrack` 配置而不同；本项目不尝试复现内核实现，也不会对真实主机执行任何变更。
