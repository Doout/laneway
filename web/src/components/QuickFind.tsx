import { ArrowUpRight, Search, X, type LucideIcon } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import './quick-find.css'

type Destination = { label: string; to: string; icon: LucideIcon; kind?: string }

export function QuickFind({ items }: { items: Destination[] }) {
  const dialog = useRef<HTMLDialogElement>(null)
  const navigate = useNavigate()
  const [visible, setVisible] = useState(false)
  const [query, setQuery] = useState('')
  const [index, setIndex] = useState(0)
  const results = visible ? items.filter(item => item.label.toLowerCase().includes(query.trim().toLowerCase())).slice(0, 30) : []
  const selected = Math.min(index, results.length - 1)

  function open() {
    setVisible(true)
    setQuery('')
    setIndex(0)
    dialog.current?.showModal()
    dialog.current?.querySelector('input')?.focus()
  }

  useEffect(() => {
    function shortcut(event: KeyboardEvent) {
      if (!(event.metaKey || event.ctrlKey) || event.key.toLowerCase() !== 'k' || event.defaultPrevented) return
      if (document.querySelector('[role="dialog"], dialog[open]')) return
      event.preventDefault()
      open()
    }
    document.addEventListener('keydown', shortcut)
    return () => document.removeEventListener('keydown', shortcut)
  }, [])

  function go(to: string) {
    dialog.current?.close()
    navigate(to)
  }

  return <>
    <button type="button" className="find-trigger" aria-label="Quick find" aria-keyshortcuts="Meta+k Control+k" onClick={open}>
      <Search size={15} /><span>Quick find</span><kbd>{navigator.platform.includes('Mac') ? '⌘' : 'Ctrl+'}K</kbd>
    </button>
    <dialog className="quick-find" aria-label="Quick find" ref={dialog} onClose={() => setVisible(false)} onClick={event => {
      if (event.target === event.currentTarget) dialog.current?.close()
    }}>
      <div className="quick-find__query">
        <Search size={18} aria-hidden="true" />
        <input type="text" role="combobox" autoComplete="off" aria-autocomplete="list"
          aria-label="Search this instance" placeholder="Search this instance" aria-controls="quick-results"
          aria-expanded="true" aria-activedescendant={selected >= 0 ? `result-${selected}` : undefined}
          value={query} onChange={event => { setQuery(event.target.value); setIndex(0) }}
          onKeyDown={event => {
            if (selected < 0 || event.nativeEvent.isComposing) return
            if (event.key === 'Enter') {
              event.preventDefault()
              go(results[selected].to)
              return
            }
            if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return
            event.preventDefault()
            const next = (selected + (event.key === 'ArrowDown' ? 1 : -1) + results.length) % results.length
            setIndex(next)
            document.getElementById(`result-${next}`)?.scrollIntoView({ block: 'nearest' })
          }} />
        <button type="button" aria-label="Close search" onClick={() => dialog.current?.close()}><X size={17} /></button>
      </div>
      <div role="listbox" aria-label="Results" id="quick-results">
        {results.map(({label, icon: Icon, to, kind}, i) => <div key={to + ':' + label} id={`result-${i}`}
          role="option" aria-selected={selected === i} onClick={() => go(to)}>
          <Icon size={16} aria-hidden="true" /><span>{label}</span><small>{kind ?? 'Page'}</small><ArrowUpRight aria-hidden="true" size={14} />
        </div>)}
      </div>
      {visible && !results.length && <p role="status">No matches in this instance.</p>}
    </dialog>
  </>
}
