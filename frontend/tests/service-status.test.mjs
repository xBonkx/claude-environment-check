import test from 'node:test'
import assert from 'node:assert/strict'
import {parseServiceStatus} from '../src/diagnostics/serviceStatus.ts'

const page = {id:'tymt9n04zgry', updated_at:'2026-11-29T18:00:00Z'}
test('Отдельные официальные компоненты читаются независимо, неизвестные состояния сохраняются', () => {
  const result = parseServiceStatus({page, components:[
    {id:'rwppv331jlwc',status:'major_outage'},
    {id:'yyzkbfz2thpt',status:'operational'},
    {id:'other',status:'operational'},
  ]})
  assert.deepEqual(result.rows.map(r => r.label), ['Работает штатно','Неизвестно','Крупный сбой'])
  assert.equal(result.updatedAt,'2026-11-29T18:00:00.000Z')
})
test('Новые состояния и отсутствие даты остаются неопределёнными; некорректная структура источника считается ошибкой', () => {
  const result = parseServiceStatus({page:{...page,updated_at:'invalid'},components:[{id:'k8w3r06qmzrp',status:'toString'}]})
  assert(result.rows.every(r => r.label === 'Неизвестно'))
  assert.equal(result.updatedAt, undefined)
  assert.throws(() => parseServiceStatus({page:{id:'other'},components:[]}))
  assert.throws(() => parseServiceStatus({page,components:{}}))
})
