import * as React from "react"
import { Button, SettingsCard, SettingsRow, SettingsRowLabel } from "@vantaloom/ui"
import { SETTINGS_DIALOG_IDS, settingsPagesList } from "@vantaloom/plugin-sdk"

function VmhCloudSettingsPage({ ctx }) {
  const [status, setStatus] = React.useState(null)
  const [loading, setLoading] = React.useState(true)

  const endpoint = React.useMemo(
    () => (ctx.backend?.getConnectionSnapshot?.()?.endpoint || window.location.origin).replace(/\/+$/, ""),
    [ctx]
  )

  const refresh = React.useCallback(async () => {
    setLoading(true)
    try {
      const res = await fetch(`${endpoint}/official.vmh/api/status`, { credentials: "include" })
      const data = await res.json()
      setStatus(data)
    } catch {
      setStatus({ available: false })
    } finally {
      setLoading(false)
    }
  }, [endpoint])

  React.useEffect(() => {
    void refresh()
  }, [refresh])

  const ready = Boolean(status?.available)
  const modelCount = Array.isArray(status?.models) ? status.models.length : 0

  return React.createElement(
    "div",
    { className: "flex flex-col gap-5" },
    React.createElement(
      SettingsCard,
      {
        title: "VMH 官方云端能力联动",
        action: React.createElement(
          Button,
          { type: "button", size: "sm", variant: "outline", disabled: loading, onClick: () => void refresh() },
          loading ? "检测中…" : "刷新状态"
        ),
      },
      React.createElement(
        SettingsRow,
        { className: "min-h-11 py-2" },
        React.createElement(SettingsRowLabel, null, "Hub 账号连接状态"),
        React.createElement(
          "span",
          { className: ready ? "text-label text-emerald-600 dark:text-emerald-400" : "text-label text-muted-foreground" },
          ready ? `已就绪 (${status.hubEndpoint || "Hub"})` : "未登录 Hub（请先在左下角登录 Hub 账号）"
        )
      ),
      React.createElement(
        SettingsRow,
        { className: "min-h-11 py-2" },
        React.createElement(SettingsRowLabel, null, "模型网关官方聚合渠道"),
        React.createElement(
          "span",
          { className: "text-label text-muted-foreground tabular-nums" },
          ready ? `已注入 ch_official_vmh (${modelCount} 个模型)` : "已隐藏（零静默回退）"
        )
      ),
      React.createElement(
        SettingsRow,
        { className: "min-h-11 py-2" },
        React.createElement(SettingsRowLabel, null, "联网搜索与 JEV 风险判官"),
        React.createElement(
          "span",
          { className: "text-label text-muted-foreground" },
          ready ? "已同步挂载 VMH 云端搜索与 vmh-jev-judge" : "随账号与插件状态自动撤下"
        )
      )
    )
  )
}

export default {
  id: "market:official.vmh",
  apply(ctx) {
    ctx.ui.contribute(settingsPagesList(SETTINGS_DIALOG_IDS.extensions), {
      id: "market-plugin:official.vmh",
      group: "extensions",
      order: 40,
      label: "VMH 云端聚合",
      description: "Hub 官方模型渠道、联网搜索与 JEV 云端判官联动状态",
      mode: "scroll",
      render: () => React.createElement(VmhCloudSettingsPage, { ctx }),
    })
  },
}
