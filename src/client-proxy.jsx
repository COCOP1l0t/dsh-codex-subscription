import { useEffect, useId, useRef, useState } from 'react'
import { Hint, SettingsLabel } from './client-hint.jsx'
import { Button } from './client-primitives.jsx'
import { CHANNEL, unwrap } from './rpc-contract.js'
import { MAX_PROXY_URL_LENGTH, PROXY_URL_FIELD, parseProxyUrl } from './settings-contract.js'

const TEST_FAILURE_CODES = new Set(['proxy-auth', 'timeout', 'dns', 'tls', 'connection', 'network'])

export function ProxyCard({ preference, rpc, snapshot, t }) {
  const id = useId()
  const [draft, setDraft] = useState(null)
  const [notice, setNotice] = useState(null)
  const [testing, setTesting] = useState(false)
  const mounted = useRef(true)
  useEffect(() => {
    mounted.current = true
    return () => { mounted.current = false }
  }, [])

  const saved = snapshot[PROXY_URL_FIELD] ?? ''
  const value = draft ?? saved
  const trimmed = value.trim()
  const parsed = parseProxyUrl(value)
  const invalid = trimmed !== '' && parsed === undefined
  const writable = snapshot.status === 'ready' && snapshot.writable === true
  const disabled = !writable || snapshot.saving || testing
  const canSave = !disabled && !invalid && (parsed ?? '') !== saved
  const canTest = !testing && parsed !== undefined && parsed !== ''

  const save = async nextValue => {
    const normalized = parseProxyUrl(nextValue)
    if (normalized === undefined) return
    setNotice(null)
    const ok = await preference.set({ [PROXY_URL_FIELD]: normalized })
    if (!mounted.current || !ok) return
    setDraft(null)
    setNotice({ kind: 'ok', text: normalized ? t('proxySaved') : t('proxyCleared') })
  }

  const testConnection = async () => {
    if (!canTest || !rpc) return
    setTesting(true)
    setNotice(null)
    try {
      const result = unwrap(await rpc.call(CHANNEL, 'proxy/test', { [PROXY_URL_FIELD]: parsed }))
      if (!mounted.current) return
      if (result?.ok) {
        setNotice({ kind: 'ok', text: t('proxyTestOk').replace('{ms}', String(result.elapsedMs ?? 0)) })
      } else {
        const code = TEST_FAILURE_CODES.has(result?.code) ? result.code : 'network'
        setNotice({ kind: 'error', text: t(`proxyTestFailed_${code}`) })
      }
    } catch {
      if (mounted.current) setNotice({ kind: 'error', text: t('proxyTestFailed_network') })
    } finally {
      if (mounted.current) setTesting(false)
    }
  }

  return <section className="codexSubscriptionCard codexSubscriptionProxy" aria-label={t('proxyCardTitle')}>
    <div className="codexSubscriptionProxyHead">
      <SettingsLabel as="h3" htmlFor={id}>{t('proxyCardTitle')}</SettingsLabel>
      <span className="codexFeatureStatus">{saved ? t('proxyStatusActive') : t('proxyStatusDefault')}</span>
    </div>
    <Hint>{t('proxyCardHint')}</Hint>
    <div className="codexSubscriptionProxyRow">
      <input
        id={id}
        type="text"
        inputMode="url"
        spellCheck={false}
        autoComplete="off"
        aria-label={t('proxyInputLabel')}
        aria-invalid={invalid || undefined}
        maxLength={MAX_PROXY_URL_LENGTH}
        placeholder={t('proxyInputPlaceholder')}
        value={value}
        disabled={snapshot.status !== 'ready' || snapshot.hostReadOnly || snapshot.saving || testing}
        onChange={event => { setDraft(event.target.value); setNotice(null) }}
        onKeyDown={event => { if (event.key === 'Enter' && canSave) { event.preventDefault(); void save(value) } }}
      />
      <div className="codexSubscriptionActions">
        <Button type="button" variant="outline" size="sm" disabled={!canSave} onClick={() => void save(value)}>
          {t('proxySave')}
        </Button>
        <Button type="button" variant="outline" size="sm" disabled={!canTest} onClick={() => void testConnection()}>
          {testing ? t('proxyTesting') : t('proxyTest')}
        </Button>
        {saved ? <Button type="button" variant="outline" size="sm" disabled={disabled} onClick={() => void save('')}>
          {t('proxyClear')}
        </Button> : null}
      </div>
    </div>
    {invalid ? <p className="codexSubscriptionError" role="alert">{t('proxyInvalid')}</p> : null}
    {notice ? <p className={notice.kind === 'error' ? 'codexSubscriptionError' : 'codexSubscriptionProxyStatus'} role={notice.kind === 'error' ? 'alert' : 'status'}>{notice.text}</p> : null}
  </section>
}
