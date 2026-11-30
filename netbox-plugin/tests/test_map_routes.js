// Run with node netbox-plugin/tests/test_map_routes.js (no npm dependencies).
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const source=fs.readFileSync(path.join(__dirname,'../netbox_l2_topology/templates/netbox_l2_topology/inc/map_routes_script.html'),'utf8');
const sandbox={module:{exports:{}}};
vm.runInNewContext(source.replace(/<\/?script>/g,''),sandbox);
const route=sandbox.module.exports;
const nodes=[{key:'a',x:180,y:250},{key:'b',x:440,y:250},{key:'c',x:700,y:250},{key:'d',x:960,y:250}];
const edges=[{id:1,a:'a',b:'b',status:'verified'},{id:2,a:'b',b:'c',status:'verified'},
 {id:3,a:'a',b:'d',status:'candidate'},{id:4,a:'b',b:'a',status:'candidate'}];
const output=route(nodes,edges,1200,600);
assert.equal(output.size,4);
assert.equal(output.get(1).length,2);
assert.equal(output.get(2).length,2);
assert.equal(output.get(3).length,4);
assert.equal(output.get(4).length,4);
const detour=output.get(3);
assert.ok(Math.abs(detour[1].y-250)>36);
assert.ok(Math.abs(detour[2].y-250)>36);
assert.notEqual(JSON.stringify(output.get(1)),JSON.stringify(output.get(4)));
assert.equal(JSON.stringify([...output]),JSON.stringify([...route(nodes,edges,1200,600)]));
assert.equal(JSON.stringify(nodes),JSON.stringify([{key:'a',x:180,y:250},{key:'b',x:440,y:250},{key:'c',x:700,y:250},{key:'d',x:960,y:250}]));
console.log('Map routing geometry checks passed');
