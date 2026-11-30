import { Icon } from '@iconify/react'
import { cn } from '@site/src/lib/utils'
import { useMemo, useState } from 'react'
import styles from './styles.module.css'

export interface BenchmarkHighlight {
  label: string
  value: string
  sub?: string
  tone?: 'positive' | 'primary' | 'neutral'
}

export interface BenchmarkMetricItem {
  /** 指标名称 */
  name: string
  /** 辅助说明（如样本轮次、数据规模） */
  note?: string
  /** 优化前数值 */
  before: number
  /** 优化后数值 */
  after: number
  /** 数值单位，例如 "ms"、"s"、"MB"、"次" */
  unit?: string
  /** 小数保留位数（未指定时自动推断） */
  decimals?: number
  /** 自定义优化前展示文案 */
  beforeLabel?: string
  /** 自定义优化后展示文案 */
  afterLabel?: string
  /** 方向：'lower' 越小越优（默认），'higher' 越大越优 */
  better?: 'lower' | 'higher'
  /** 自定义提升胶囊文案；不传则自动计算百分比与倍数 */
  badge?: string
  /** 点击展开的根因分析或优化手段简述 */
  detail?: string
}

export interface BenchmarkGroup {
  id: string
  label: string
  icon?: string
  beforeTag?: string
  afterTag?: string
  items: BenchmarkMetricItem[]
}

export interface BenchmarkChartProps {
  /** 图表标题 */
  title?: string
  /** 副标题或测试说明 */
  subtitle?: string
  /** 顶部核心 KPI 卡片 */
  highlights?: BenchmarkHighlight[]
  /** 单组模式指标列表 */
  items?: BenchmarkMetricItem[]
  /** 多维分组切换模式 */
  groups?: BenchmarkGroup[]
  /** 默认激活的分组 ID */
  defaultGroupId?: string
  /** 优化前标签（默认 "优化前"） */
  beforeTag?: string
  /** 优化后标签（默认 "优化后"） */
  afterTag?: string
  /** 默认视图：'dual' 双轨对比，'delta' 削减透视 */
  defaultMode?: 'dual' | 'delta'
  /** 底部测试口径脚注 */
  footnote?: string
  /** 自定义外层类名 */
  className?: string
}

type ViewMode = 'dual' | 'delta'

function inferDecimals(n: number): number {
  if (Number.isInteger(n)) return 0
  const str = String(n)
  const dotIdx = str.indexOf('.')
  return dotIdx === -1 ? 0 : Math.min(str.length - dotIdx - 1, 3)
}

function formatMetricValue(value: number, decimals: number, unit?: string): string {
  const formatted = new Intl.NumberFormat('en-US', {
    minimumFractionDigits: decimals,
    maximumFractionDigits: decimals,
  }).format(value)
  return unit ? `${formatted} ${unit}` : formatted
}

function computeBadge(item: BenchmarkMetricItem): string {
  if (item.badge) return item.badge
  const better = item.better ?? 'lower'
  const { before, after } = item

  if (better === 'lower') {
    if (before <= 0) return '0%'
    if (after === 0) return '-100% · 清零'
    const pct = ((after - before) / before) * 100
    const pctText = `${pct > 0 ? '+' : ''}${pct.toFixed(Math.abs(pct) >= 99.95 ? 0 : 1)}%`
    const ratio = before / after
    if (ratio >= 1.5) {
      const ratioText = ratio >= 10 ? `${Math.round(ratio)}×` : `${ratio.toFixed(1)}×`
      return `${pctText} · ${ratioText}`
    }
    return pctText
  }

  if (before <= 0) return after > 0 ? '新增' : '0%'
  const pct = ((after - before) / before) * 100
  const pctText = `${pct >= 0 ? '+' : ''}${pct.toFixed(1)}%`
  const ratio = after / before
  if (ratio >= 1.5) {
    const ratioText = ratio >= 10 ? `${Math.round(ratio)}×` : `${ratio.toFixed(1)}×`
    return `${pctText} · ${ratioText}`
  }
  return pctText
}

export default function BenchmarkChart({
  title,
  subtitle,
  highlights,
  items,
  groups,
  defaultGroupId,
  beforeTag = '优化前',
  afterTag = '优化后',
  defaultMode = 'dual',
  footnote,
  className,
}: BenchmarkChartProps) {
  const normalizedGroups = useMemo<BenchmarkGroup[]>(() => {
    if (groups && groups.length > 0) return groups
    return [
      {
        id: 'default',
        label: '默认',
        beforeTag,
        afterTag,
        items: items ?? [],
      },
    ]
  }, [afterTag, beforeTag, groups, items])

  const [activeGroupId, setActiveGroupId] = useState<string>(
    defaultGroupId ?? normalizedGroups[0]?.id ?? 'default',
  )
  const [mode, setMode] = useState<ViewMode>(defaultMode)
  const [expandedMap, setExpandedMap] = useState<Record<string, boolean>>({})

  const activeGroup = useMemo(
    () => normalizedGroups.find(g => g.id === activeGroupId) ?? normalizedGroups[0],
    [activeGroupId, normalizedGroups],
  )

  const currentBeforeTag = activeGroup?.beforeTag ?? beforeTag
  const currentAfterTag = activeGroup?.afterTag ?? afterTag
  const hasAnyDetail = Boolean(activeGroup?.items.some(item => Boolean(item.detail)))

  const toggleDetail = (rowKey: string) => {
    setExpandedMap(prev => ({
      ...prev,
      [rowKey]: !prev[rowKey],
    }))
  }

  return (
    <section
      className={cn('not-prose', styles.container, className)}
      aria-label={title ?? '性能对比图表'}
    >
      <div className={styles.header}>
        <div className={styles.titleWrap}>
          {title && <h4 className={styles.title}>{title}</h4>}
          {subtitle && <p className={styles.subtitle}>{subtitle}</p>}
        </div>

        <div className={styles.controls}>
          <div className={styles.modeSwitch} role="group" aria-label="图表视图模式">
            {([
              { value: 'dual', label: '双轨对比' },
              { value: 'delta', label: '削减透视' },
            ] as const).map(opt => (
              <button
                key={opt.value}
                type="button"
                onClick={() => setMode(opt.value)}
                aria-pressed={mode === opt.value}
                className={cn(styles.modeBtn, mode === opt.value && styles.modeBtnActive)}
              >
                {opt.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      {highlights && highlights.length > 0 && (
        <div className={styles.kpiGrid}>
          {highlights.map(kpi => (
            <div key={kpi.label} className={styles.kpiCard}>
              <span className={styles.kpiLabel}>{kpi.label}</span>
              <span
                className={cn(
                  styles.kpiValue,
                  kpi.tone === 'primary' && styles.kpiValuePrimary,
                  kpi.tone === 'neutral' && styles.kpiValueNeutral,
                )}
              >
                {kpi.value}
              </span>
              {kpi.sub && <span className={styles.kpiSub}>{kpi.sub}</span>}
            </div>
          ))}
        </div>
      )}

      {normalizedGroups.length > 1 && (
        <div className={styles.tabBar} role="tablist" aria-label="对比维度切换">
          {normalizedGroups.map((group) => {
            const selected = group.id === activeGroup?.id
            return (
              <button
                key={group.id}
                type="button"
                role="tab"
                aria-selected={selected}
                onClick={() => setActiveGroupId(group.id)}
                className={cn(styles.tabBtn, selected && styles.tabBtnActive)}
              >
                {group.icon && <Icon icon={group.icon} width={14} height={14} />}
                <span>{group.label}</span>
              </button>
            )
          })}
        </div>
      )}

      <div className={styles.legendBar}>
        <div className={styles.legendItems}>
          {mode === 'dual'
            ? (
                <>
                  <span className={styles.legendItem}>
                    <span className={styles.legendDotBefore} />
                    <span>{currentBeforeTag}</span>
                  </span>
                  <span className={styles.legendItem}>
                    <span className={styles.legendDotAfter} />
                    <span>{currentAfterTag}</span>
                  </span>
                </>
              )
            : (
                <>
                  <span className={styles.legendItem}>
                    <span className={styles.legendDotAfter} />
                    <span>{`${currentAfterTag}开销`}</span>
                  </span>
                  <span className={styles.legendItem}>
                    <span className={styles.legendDotSaved} />
                    <span>已消除冗余 / 净提升空间</span>
                  </span>
                </>
              )}
        </div>

        {hasAnyDetail && (
          <span className={styles.hintText}>点击指标行可展开根因说明</span>
        )}
      </div>

      <div className={styles.metricList}>
        {activeGroup?.items.map((item) => {
          const rowKey = `${activeGroup.id}-${item.name}`
          const isExpanded = Boolean(expandedMap[rowKey])
          const decimals = item.decimals ?? Math.max(inferDecimals(item.before), inferDecimals(item.after))
          const maxVal = Math.max(item.before, item.after, 0.0001)
          const beforePct = item.before <= 0 ? 0 : Math.max((item.before / maxVal) * 100, 2)
          const afterPct = item.after <= 0 ? 0 : Math.max((item.after / maxVal) * 100, 2)
          const badgeText = computeBadge(item)
          const better = item.better ?? 'lower'

          const remainPct = better === 'lower'
            ? (item.before > 0 ? Math.min(Math.max((item.after / item.before) * 100, item.after > 0 ? 2.2 : 0), 100) : 0)
            : (item.after > 0 ? Math.min(Math.max((item.before / item.after) * 100, 2.2), 100) : 0)
          const savedPct = Math.max(100 - remainPct, 0)
          const deltaDiff = Math.abs(item.before - item.after)
          const beforeDisplay = item.beforeLabel ?? formatMetricValue(item.before, decimals, item.unit)
          const afterDisplay = item.afterLabel ?? formatMetricValue(item.after, decimals, item.unit)

          return (
            <div
              key={rowKey}
              className={cn(styles.metricCard, item.detail && styles.metricCardInteractive)}
              onClick={item.detail ? () => toggleDetail(rowKey) : undefined}
              onKeyDown={
                item.detail
                  ? (e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault()
                        toggleDetail(rowKey)
                      }
                    }
                  : undefined
              }
              role={item.detail ? 'button' : undefined}
              tabIndex={item.detail ? 0 : undefined}
              aria-expanded={item.detail ? isExpanded : undefined}
            >
              <div className={styles.metricHead}>
                <div className={styles.metricTitleRow}>
                  <span className={styles.metricName}>{item.name}</span>
                  {item.note && <span className={styles.metricNote}>{item.note}</span>}
                </div>

                <div className={styles.metricRight}>
                  <span className={styles.badge}>{badgeText}</span>
                  {item.detail && (
                    <Icon
                      icon="lucide:chevron-down"
                      width={14}
                      height={14}
                      className={cn(styles.chevron, isExpanded && styles.chevronOpen)}
                    />
                  )}
                </div>
              </div>

              {mode === 'dual'
                ? (
                    <div className={styles.dualBars}>
                      <div className={styles.barRow}>
                        <span className={styles.barTag}>{currentBeforeTag}</span>
                        <div className={styles.barTrack}>
                          <div
                            className={styles.barFillBefore}
                            style={{ width: `${beforePct}%` }}
                          />
                        </div>
                        <span className={cn(styles.barVal, styles.barValBefore)}>
                          {beforeDisplay}
                        </span>
                      </div>

                      <div className={styles.barRow}>
                        <span className={styles.barTag}>{currentAfterTag}</span>
                        <div className={styles.barTrack}>
                          <div
                            className={styles.barFillAfter}
                            style={{ width: `${afterPct}%` }}
                          />
                        </div>
                        <span className={cn(styles.barVal, styles.barValAfter)}>
                          {afterDisplay}
                        </span>
                      </div>
                    </div>
                  )
                : (
                    <div className={styles.deltaWrap}>
                      <div className={styles.deltaTrack}>
                        <div
                          className={styles.deltaRemain}
                          style={{ width: `${remainPct}%` }}
                        />
                        <div
                          className={styles.deltaSaved}
                          style={{ width: `${savedPct}%` }}
                        />
                      </div>

                      <div className={styles.deltaMeta}>
                        <span className={styles.deltaCurrent}>
                          {`${currentBeforeTag} ${beforeDisplay} → ${currentAfterTag} ${afterDisplay}`}
                        </span>
                        <span className={styles.deltaSavedLabel}>
                          {`${better === 'lower' ? '削减 ' : '净增 '}${formatMetricValue(deltaDiff, decimals, item.unit)}`}
                        </span>
                      </div>
                    </div>
                  )}

              {item.detail && isExpanded && (
                <div className={styles.detailInner}>{item.detail}</div>
              )}
            </div>
          )
        })}
      </div>

      {footnote && <div className={styles.footnote}>{footnote}</div>}
    </section>
  )
}
