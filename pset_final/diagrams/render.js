// Renders diagrams.js (Excalidraw skeletons) to png/*.png and src/*.excalidraw.
// Serve this folder first:  python3 -m http.server 8765   then:  npm install && npm run render
const { chromium } = require('playwright'); const fs=require('fs');
(async()=>{
 const b=await chromium.launch(); const p=await b.newPage();
 p.on('console',m=>console.log('console:',m.text())); p.on('pageerror',e=>console.log('err:',e.message));
 await p.goto('http://127.0.0.1:8765/index.html'); await p.waitForFunction(()=>window.ExcalidrawLib&&window.DIAGRAMS);
 await p.evaluate(()=>document.fonts.load('20px Virgil'));
 for (const name of ['stages','fig8','fig9','fig10','fig11']) {
  const out=await p.evaluate(async(name)=>{
   const L=window.ExcalidrawLib; const els=L.convertToExcalidrawElements(window.DIAGRAMS[name](),{regenerateIds:false});
   const blob=await L.exportToBlob({elements:els,appState:{exportBackground:true,viewBackgroundColor:'#ffffff',exportScale:2},files:null,exportPadding:24,mimeType:'image/png'});
   const buf=new Uint8Array(await blob.arrayBuffer()); let s=''; for(const c of buf) s+=String.fromCharCode(c);
   const scene=L.serializeAsJSON(els,{viewBackgroundColor:'#ffffff'},{}, 'local');
   return {png:btoa(s), scene};
  },name);
  const out_name = name === 'stages' ? 'five-stages' : name;
  fs.writeFileSync('png/'+out_name+'.png',Buffer.from(out.png,'base64')); fs.writeFileSync('src/'+out_name+'.excalidraw',out.scene); console.log('wrote',name);
 }
 await b.close();
})();
