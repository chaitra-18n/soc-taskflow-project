import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react'
import { io } from 'socket.io-client'

const LiveCtx = createContext(null)
export const useLive = () => useContext(LiveCtx)
const EVENTS = ['stats', 'security_event', 'incident', 'detection', 'alert', 'agent_status', 'app_logs', 'network_logs',
  'notification', 'response_action']

export function LiveProvider({ children }) {
  const [connected, setConnected] = useState(false)
  const [stats, setStats] = useState(null)
  const [feed, setFeed] = useState([])
  const listeners = useRef(new Set())
  useEffect(() => {
    const socket = io({ transports: ['websocket', 'polling'], withCredentials: true })
    socket.on('connect', () => setConnected(true))
    socket.on('disconnect', () => setConnected(false))
    EVENTS.forEach((ev) => socket.on(ev, (payload) => {
      if (ev === 'stats') setStats(payload)
      if (ev === 'security_event' || ev === 'alert') {
        setFeed((f) => [{ ev, payload, at: Date.now() }, ...f].slice(0, 60))
      }
      listeners.current.forEach((fn) => fn(ev, payload))
    }))
    return () => socket.disconnect()
  }, [])
  const subscribe = useCallback((fn) => { listeners.current.add(fn); return () => listeners.current.delete(fn) }, [])
  return <LiveCtx.Provider value={{ connected, stats, feed, subscribe }}>{children}</LiveCtx.Provider>
}

/** Fetch data and re-fetch (throttled) whenever one of `events` arrives over the socket. */
export function useLiveQuery(fetcher, events = [], deps = [], throttleMs = 1500) {
  const { subscribe } = useLive()
  const [data, setData] = useState(null)
  const [error, setError] = useState(null)
  const timer = useRef(null)
  const last = useRef(0)
  const run = useCallback(() => {
    last.current = Date.now()
    fetcher().then((d) => { setData(d); setError(null) }).catch(setError)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps)
  useEffect(() => { run() }, [run])
  useEffect(() => subscribe((ev) => {
    if (!events.includes(ev)) return
    const wait = Math.max(0, throttleMs - (Date.now() - last.current))
    clearTimeout(timer.current)
    timer.current = setTimeout(run, wait)
  }), [subscribe, run])
  return { data, error, reload: run }
}
