// Keep a byte-for-byte copy of the built UI inside the Go package that embeds
// it. The copy is committed so `go build` never needs Node installed.
import { cpSync, mkdirSync, rmSync } from 'node:fs'
import { resolve } from 'node:path'

const src = resolve('dist')
const dst = resolve('../../internal/api/adminui/dist')

rmSync(dst, { recursive: true, force: true })
mkdirSync(dst, { recursive: true })
cpSync(src, dst, { recursive: true })
console.log(`copied ${src} -> ${dst}`)
