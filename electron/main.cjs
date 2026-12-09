'use strict';
const {app,BrowserWindow,ipcMain,dialog,Menu,shell,protocol,net,session} = require('electron');
const fs = require('node:fs/promises');
const {constants:fsConstants} = require('node:fs');
const path = require('node:path');
const {pathToFileURL} = require('node:url');
const {randomUUID} = require('node:crypto');
const {CoreBridge} = require('./core-bridge.cjs');
const {readJson,atomicJson:writeLocalJson}=require('./local-store.cjs');
const {acquireRuntime}=require('./pq-authority.cjs');
const {createPolicyPresets}=require('./policy-presets.cjs');
const {SessionPolicy,launchArguments,reportText}=require('./session-policy.cjs');
const {SUPPORTED,IMAGE,supported,safeName,validatePreset,validatePresetPack,validateSave} = require('./security.cjs');
protocol.registerSchemesAsPrivileged([{scheme:'ki-media',privileges:{standard:true,secure:true,supportFetchAPI:true,stream:true}}]);
let window, core, desktopAuthority, policyPresets, dirty=false, writing=false, presetWriting=false, config={}, userDir, quitting=false;
const policyNotices=new Set();
const launch=launchArguments(process.argv,app.isPackaged);
const mode=new SessionPolicy(launch.locked||process.env.KI_READ_ONLY==='1');
let pendingLaunchFiles=[...launch.files],launchReady=false;
let pendingInspectionLock=false;
function retireCore(previous){if(previous)void previous.close().catch(error=>dialog.showErrorBox('KI Metadata Workbench',error.message));}
function lockInspection(){if(writing){pendingInspectionLock=true;return;}pendingInspectionLock=false;mode.lock();if(core){const previous=core;core=createCore();retireCore(previous);}window?.webContents.send('ki:session',mode.state());}
function finishWrite(){writing=false;if(pendingInspectionLock)lockInspection();}
async function deliverLaunchFiles(files){if(!launchReady){pendingLaunchFiles.push(...files);return;}const result=await collect(files);if(window&&!window.isDestroyed())window.webContents.send('ki:openFiles',result);}
app.on('open-file',(event,file)=>{event.preventDefault();void deliverLaunchFiles([file]);});
const singleInstance=app.requestSingleInstanceLock();
if(!singleInstance)app.quit();
app.on('second-instance',(_event,argv)=>{const next=launchArguments(argv,app.isPackaged);if(next.locked)lockInspection();void deliverLaunchFiles(next.files);if(window){if(window.isMinimized())window.restore();window.show();window.focus();}});
const approved = new Set(), artworkPaths = new Set(), mediaTokens = new Map(), historyTokens = new Set(), exportFolders = new Map();
const builtinTeam = {id:'builtin-ki-team',name:'KI · Media credit',policy:'keep',builtin:true,fields:{label:'Kuykendall Industries'}};
const builtinDocument = {id:'builtin-ki-document',name:'KI · Document properties',policy:'keep',builtin:true,fields:{company:'Kuykendall Industries'}};
const builtin = {id:'builtin-ki-release',name:'Kuykendall Industries · Release',policy:'keep',builtin:true,
  fields:{artist:'Montgomery Kuykendall',album_artist:'Montgomery Kuykendall',label:'Kuykendall Industries'}};
const builtinImagePrivacy = {id:'builtin-image-privacy',name:'Private sharing · Strip image metadata',policy:'strip_metadata',builtin:true,fields:{}};
const renderer = pathToFileURL(path.join(__dirname,'../dist/renderer/index.html')).href;
function validateSender(event) {if(!window || event.sender!==window.webContents || event.senderFrame!==window.webContents.mainFrame || event.senderFrame.url.split('#')[0]!==renderer)throw Error('Untrusted IPC sender.');}
async function currentAuthority(){if(!desktopAuthority)throw Error('The protected desktop authority is unavailable.');await desktopAuthority.checkCurrent();}
async function atomicJson(file,value,{checkCurrent}={}){await currentAuthority();return writeLocalJson(file,value,{beforePublish:async()=>{await currentAuthority();if(checkCurrent)await checkCurrent();}});}
function handle(name,fn){ipcMain.handle('ki:'+name,async(event,...args)=>{validateSender(event);await currentAuthority();const result=await fn(...args);await currentAuthority();return result;});}
async function selected(file){if(typeof file!=='string'||!approved.has(file))throw Error('Choose this file with the file picker or drag it into the app first.');return file;}
async function approve(file,art=false){const stat=await fs.lstat(file);if(!stat.isFile()||stat.isSymbolicLink())throw Error('Only regular files are supported.');const real=await fs.realpath(file);if(art){if(!IMAGE.has(path.extname(real).toLowerCase()))throw Error('Artwork must be JPEG or PNG.');artworkPaths.add(real);}else if(!supported(real))throw Error('This file cannot be opened.');approved.add(real);return real;}
async function collect(paths){const result={paths:[],warnings:[]};let visited=0;
  const walk=async(file)=>{if(result.paths.length>=1000||visited++>=10000){if(!result.warnings.includes('Import limit reached (1,000 files / 10,000 directory entries).'))result.warnings.push('Import limit reached (1,000 files / 10,000 directory entries).');return;}
    try{const stat=await fs.lstat(file);if(stat.isSymbolicLink()){result.warnings.push('Skipped link: '+path.basename(file));return;}
      if(stat.isDirectory()){if(path.basename(file).startsWith('.'))return;for(const entry of await fs.readdir(file))await walk(path.join(file,entry));}
      else if(supported(file))result.paths.push(await approve(file));else result.warnings.push('Unsupported: '+path.basename(file));
    }catch(error){result.warnings.push(path.basename(file)+': '+error.message);}};
  for(const file of paths.slice(0,1000))if(typeof file==='string')await walk(file);
  result.paths=[...new Set(result.paths)];result.warnings=result.warnings.slice(0,100);return result;
}
async function readPresetJson(file,consume=value=>value) {
  const limit=8*1024*1024;
  const entry=await fs.lstat(file,{bigint:true});
  if(!entry.isFile()||entry.isSymbolicLink()||entry.nlink!==1n||entry.size>BigInt(limit))throw Error('Choose a preset JSON file under 8 MiB.');
  const handle=await fs.open(file,fsConstants.O_RDONLY|(fsConstants.O_NOFOLLOW||0));
  let bytes;
  const identity=stat=>[stat.dev,stat.ino,stat.size,stat.mtimeNs,stat.ctimeNs,stat.nlink].map(String).join(':');
  try {
    const before=await handle.stat({bigint:true});
    if(!before.isFile()||identity(before)!==identity(entry))throw Error('The preset file changed. Select it again.');
    bytes=Buffer.alloc(Number(before.size));let offset=0;
    while(offset<bytes.length){const row=await handle.read(bytes,offset,bytes.length-offset,offset);if(!row.bytesRead)throw Error('The preset file changed. Select it again.');offset+=row.bytesRead;}
    const current=await fs.lstat(file,{bigint:true});
    if(current.isSymbolicLink()||identity(await handle.stat({bigint:true}))!==identity(before)||identity(current)!==identity(before))throw Error('The preset file changed. Select it again.');
    return await consume(JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes)),bytes);
  }finally{bytes?.fill(0);await handle.close();}
}
async function customPresets(){const rows=await readJson(path.join(userDir,'presets.json'),[]);return Array.isArray(rows)?rows.filter(p=>p&&typeof p.name==='string').map(p=>{try{return validatePreset(p);}catch{return null;}}).filter(Boolean):[];}
async function presetCollection(){
  const local=await customPresets();let organization={rows:[],rejected:[]};
  try{organization=await policyPresets.list();}
  catch(error){await currentAuthority();if(!policyNotices.has('store')){policyNotices.add('store');void dialog.showMessageBox(window,{type:'warning',message:'Organization policies could not be loaded.',detail:error.message,buttons:['OK']});}}
  if(organization.rejected.length){
    const identity=organization.rejected.join(':');
    if(!policyNotices.has(identity)){policyNotices.add(identity);void dialog.showMessageBox(window,{type:'warning',message:'Some organization policies are unavailable.',detail:'Their signatures or current issuer authority were rejected. They are excluded from the preset list. Local templates remain available.',buttons:['OK']});}
  }
  return [builtinTeam,builtinDocument,builtin,builtinImagePrivacy,...local,...organization.rows];
}
async function withPresetWrite(action){
  if(presetWriting)throw Error('Wait for the current preset change to finish.');
  presetWriting=true;try{return await action();}finally{presetWriting=false;}
}
async function removeUnavailablePolicies(){
  return withPresetWrite(async()=>{
    const {rejected}=await policyPresets.list();if(!rejected.length){await dialog.showMessageBox(window,{type:'info',message:'No unavailable organization policies are stored.',buttons:['OK']});return;}
    const answer=await dialog.showMessageBox(window,{type:'warning',message:'Remove unavailable organization policy packs?',detail:'This removes '+rejected.length+' rejected pack(s) from this device. It does not change metadata in any file.',buttons:['Cancel','Remove packs'],defaultId:0,cancelId:0});if(answer.response!==1)return;
    await policyPresets.remove(rejected);
  });
}
function enginePath(name,settings=config) {
  const filename=name+(process.platform==='win32'?'.exe':'');
  const bundled=path.join(process.resourcesPath||'', 'bin', name==='exiftool'?'exiftool':'', filename);
  const dev=path.join(__dirname,'../vendor',process.platform==='win32'?'win32-x64':process.platform==='linux'?'linux-x64':'local',name==='exiftool'?'exiftool':'',filename);
  const selected=settings[name];
  return (typeof selected==='string'?selected:selected?.path) || (require('node:fs').existsSync(bundled)?bundled:require('node:fs').existsSync(dev)?dev:'');
}
function createCore(settings=config){const binary=app.isPackaged?path.join(process.resourcesPath,'bin','ki-meta'+(process.platform==='win32'?'.exe':'')):path.join(__dirname,'../native/target/release','ki-meta'+(process.platform==='win32'?'.exe':''));return new CoreBridge(binary,{KI_DATA_DIR:userDir,KI_READ_ONLY:mode.state().read_only?'1':'0',KI_TOOL_SELECTIONS:JSON.stringify(settings),KI_FFMPEG:enginePath('ffmpeg',settings),KI_FFPROBE:enginePath('ffprobe',settings),KI_EXIFTOOL:enginePath('exiftool',settings)});}
function toolIdentity(lease){return {path:lease.path,bytes:lease.bytes,sha256:lease.sha256,sha512:lease.sha512};}
async function loadToolSettings(){
  const leases=[];
  try{
    const stored=await readJson(path.join(userDir,'tools.json'),{},{maximum:65536});
    if(!stored||typeof stored!=='object'||Array.isArray(stored)||Object.keys(stored).some(name=>!['ffmpeg','ffprobe','exiftool'].includes(name)))throw Error('Invalid selected-tool settings.');
    const settings={};let changed=false;
    for(const [name,selection]of Object.entries(stored)){
      const selectedPath=typeof selection==='string'?selection:selection?.path;
      if(typeof selectedPath!=='string'||!path.isAbsolute(selectedPath))throw Error('Invalid selected-tool path.');
      const lease=await desktopAuthority.admitTool(name,selectedPath);leases.push(lease);
      const identity=toolIdentity(lease);
      if(typeof selection!=='string'&&(selection.path!==identity.path||selection.bytes!==identity.bytes||selection.sha256!==identity.sha256||selection.sha512!==identity.sha512))throw Error('A selected tool changed. Select an enrolled executable again.');
      settings[name]=identity;changed||=typeof selection==='string';
    }
    if(changed)await atomicJson(path.join(userDir,'tools.json'),settings,{checkCurrent:async()=>{for(const lease of leases)await lease.checkCurrent();}});
    return settings;
  }catch(error){
    await currentAuthority();
    const answer=await dialog.showMessageBox({type:'error',title:'Selected tools are unavailable',message:'The saved tool selection was rejected.',detail:error.message+' You can explicitly return to the bundled tools covered by this release.',buttons:['Close','Use bundled tools'],defaultId:0,cancelId:0});
    if(answer.response!==1)throw error;
    await atomicJson(path.join(userDir,'tools.json'),{});return {};
  }finally{const results=await Promise.allSettled(leases.map(lease=>lease.close()));const failed=results.find(result=>result.status==='rejected');if(failed)throw failed.reason;}
}
async function copyDestination(folder,source,privateCopy,neutral,index) {
  const ext=path.extname(source);const base=neutral?'KI-share-'+String(index).padStart(3,'0'):safeName(path.basename(source,ext)+(privateCopy?' private':' KI'),'KI-file');
  for(let n=0;n<10000;n++){const file=path.join(folder,base+(n?' ('+n+')':'')+ext);try{await fs.lstat(file);}catch(e){if(e.code==='ENOENT')return file;throw e;}}
  throw Error('Too many files with that name in the export folder.');
}

async function archiveStatus(){return core.call('archive_status');}
async function archiveAction(method,params,status){
  if(method!=='archive_export')mode.assertWritable();
  const pending=status?.pendingOperation;
  return core.call(method,{...params,operationId:pending?.method===method?pending.operationId:randomUUID()});
}
async function withArchiveWrite(action,{allowInspectExport=false}={}){
  if(!allowInspectExport)mode.assertWritable();if(writing||core.pending.size)throw Error('Wait for the current operation to finish.');
  writing=true;try{return await action();}finally{finishWrite();}
}
async function pendingArchiveApproval(receipt,method){
  if(receipt?.requiresOwnerSignature!==true)return false;
  const message=method==='archive_enable'?'Protection is enabled; recovery approval is prepared.':
    method==='archive_export_recovery'?'A recovery approval candidate was exported.':'Owner approval is prepared; this operation is not confirmed.';
  await dialog.showMessageBox(window,{type:'info',message,
    detail:'The candidate requires the owner’s offline approval before it grants recovery or transition authority.',buttons:['OK']});
  return true;
}
async function protectedRecovery(){
  return withArchiveWrite(async()=>{
    const status=await archiveStatus();
    const buttons=status.enabled?['Close','Protect existing history','Export recovery key','Recover custody']:['Cancel','Enable protection','Recover custody'];
    const answer=await dialog.showMessageBox(window,{type:'info',title:'Protected recovery',
      message:status.enabled?'Protected backups and history are enabled.':'Protect complete original backups and history?',
      detail:status.enabled?'Removed metadata remains recoverable from protected originals. Existing plaintext history requires an explicit migration. Keep the recovery key outside media folders, backup folders and exported archives.':'New recovery data will use authenticated encryption. Media bytes remain unchanged. Existing originals and backups retain removed metadata until explicitly migrated. A separate recovery key is required.',
      buttons,defaultId:0,cancelId:0});
    if(answer.response===0)return;
    if(!status.enabled&&answer.response===1){
      const custody=await dialog.showOpenDialog(window,{title:'Choose a private key-custody folder outside media and backup folders',properties:['openDirectory','createDirectory']});if(custody.canceled)return;
      const recovery=await dialog.showSaveDialog(window,{title:'Save the separate offline recovery key',defaultPath:'KI-Metadata-Recovery.key',filters:[{name:'Recovery key',extensions:['key']}]});if(recovery.canceled||!recovery.filePath)return;
      const confirm=await dialog.showMessageBox(window,{type:'warning',message:'Enable protected recovery?',detail:'Keep this recovery key separate from protected archives. Losing both OS custody and the recovery key prevents restoration.',buttons:['Cancel','Enable protection'],defaultId:0,cancelId:0});if(confirm.response!==1)return;
      const receipt=await archiveAction('archive_enable',{custodyDirectory:await fs.realpath(custody.filePaths[0]),recoveryFile:recovery.filePath},status);
      if(await pendingArchiveApproval(receipt,'archive_enable'))return;
    }else if(status.enabled&&answer.response===1){
      const confirm=await dialog.showMessageBox(window,{type:'warning',message:'Protect up to 32 existing history entries?',detail:'Each complete original and its journal must round-trip before its protected replacement is published. This can be repeated to continue the migration.',buttons:['Cancel','Protect this batch'],defaultId:0,cancelId:0});if(confirm.response!==1)return;
      const result=await archiveAction('archive_migrate',{migrationOnly:true,limit:32},status);
      if(await pendingArchiveApproval(result,'archive_migrate'))return;
      await dialog.showMessageBox(window,{type:'info',message:'History migration batch finished.',detail:'Completed: '+result.completed+'. Remaining: '+result.remaining+'.',buttons:['OK']});return;
    }else if(status.enabled&&answer.response===2){
      const pick=await dialog.showSaveDialog(window,{title:'Export the separate offline recovery key',defaultPath:'KI-Metadata-Recovery.key',filters:[{name:'Recovery key',extensions:['key']}]});if(pick.canceled||!pick.filePath)return;
      const receipt=await archiveAction('archive_export_recovery',{output:pick.filePath},status);
      if(await pendingArchiveApproval(receipt,'archive_export_recovery'))return;
    }else{
      const pick=await dialog.showOpenDialog(window,{title:'Select the separately stored recovery key',properties:['openFile'],filters:[{name:'Recovery key',extensions:['key']}]});if(pick.canceled)return;
      const confirm=await dialog.showMessageBox(window,{type:'warning',message:'Recover protected-archive custody?',detail:'Recovery must satisfy the current owner, key generation and security floor. It cannot restore revoked authority.',buttons:['Cancel','Recover custody'],defaultId:0,cancelId:0});if(confirm.response!==1)return;
      const receipt=await archiveAction('archive_import_recovery',{input:pick.filePaths[0]},status);
      if(await pendingArchiveApproval(receipt,'archive_import_recovery'))return;
    }
    await dialog.showMessageBox(window,{type:'info',message:'Protected recovery settings updated.',buttons:['OK']});
  });
}
async function exportProtectedHistory(){
  return withArchiveWrite(async()=>{
    const status=await archiveStatus();if(!status.enabled)throw Error('Enable protected recovery before exporting protected history.');
    const pick=await dialog.showSaveDialog(window,{title:'Export protected history records',defaultPath:'KI-Metadata-History.kiarchive',filters:[{name:'Protected archive',extensions:['kiarchive']}]});if(pick.canceled||!pick.filePath)return;
    const receipt=await archiveAction('archive_export',{kind:'history',output:pick.filePath},status);
    await pendingArchiveApproval(receipt,'archive_export');
  },{allowInspectExport:true});
}
async function restoreProtectedExport(){
  return withArchiveWrite(async()=>{
    const status=await archiveStatus();
    const input=await dialog.showOpenDialog(window,{title:'Restore a protected export to a new file',properties:['openFile'],filters:[{name:'Protected archive',extensions:['kiarchive']}]});if(input.canceled)return;
    const output=await dialog.showSaveDialog(window,{title:'Save restored plaintext as a new file',defaultPath:safeName(path.basename(input.filePaths[0],'.kiarchive')+'.restored'),filters:[{name:'Restored file',extensions:['*']}]});if(output.canceled||!output.filePath)return;
    const confirm=await dialog.showMessageBox(window,{type:'warning',message:'Restore this export as plaintext?',detail:'The authenticated original bytes will be written to a new file. Existing files are never replaced by this action.',buttons:['Cancel','Restore new file'],defaultId:0,cancelId:0});if(confirm.response!==1)return;
    const receipt=await archiveAction('archive_restore_export',{input:input.filePaths[0],output:output.filePath},status);
    await pendingArchiveApproval(receipt,'archive_restore_export');
  });
}
function menuAction(action){void action().catch(error=>dialog.showErrorBox('KI Metadata Workbench',error.message||'The operation was rejected.'));}
async function exportDocumentText(text,format,suggested,title){
  if(typeof text!=='string'||Buffer.byteLength(text,'utf8')>24*1024*1024)throw Error('Exports must contain at most 24 MiB of text.');
  return withArchiveWrite(async()=>{
    const status=await archiveStatus();
    const protectedExport=status.enabled===true;
    const pick=await dialog.showSaveDialog(window,{title:protectedExport?'Export protected '+title:title,
      defaultPath:protectedExport?safeName(suggested)+'.kiarchive':safeName(suggested),
      filters:protectedExport?[{name:'Protected archive',extensions:['kiarchive']}]:[{name:format.toUpperCase(),extensions:[format]}]});
    if(pick.canceled||!pick.filePath)return null;
    const current=await archiveStatus();
    if(current.enabled!==status.enabled||current.keyId!==status.keyId||current.generation!==status.generation)throw Error('Archive protection changed. Export again with the current settings.');
    if(protectedExport){const receipt=await archiveAction('archive_export',{output:pick.filePath,kind:'audit',content:text,format},current);
      if(await pendingArchiveApproval(receipt,'archive_export'))return null;}
    else{
      const bytes=Buffer.from(text,'utf8');
      try{await currentAuthority();await fs.writeFile(pick.filePath,bytes,{flag:'wx',mode:0o600});}finally{bytes.fill(0);}
    }
    return pick.filePath;
  },{allowInspectExport:true});
}

async function register(){
  handle('openLegalLink',async kind=>{const links={contact:'https://kuykendall.industries/contact?category=Privacy%20%2F%20Data%20Request',privacy:'https://kuykendall.industries/privacy'};if(!Object.hasOwn(links,kind))throw Error('Unknown legal link.');await shell.openExternal(links[kind]);});
  handle('sessionState',()=>mode.state());
  handle('setReadOnly',async value=>{const state=mode.set(value,writing);const previous=core;core=createCore();await previous.close();return state;});
  handle('launchFiles',async()=>{launchReady=true;const files=pendingLaunchFiles;pendingLaunchFiles=[];return collect(files);});
  handle('pickFiles',async folder=>{const pick=await dialog.showOpenDialog(window,{title:folder?'Add a folder':'Open files',properties:folder?['openDirectory']:['openFile','multiSelections'],filters:folder?undefined:[{name:'All files',extensions:['*']},{name:'Editable formats',extensions:[...SUPPORTED].map(e=>e.slice(1))}]});return pick.canceled?{paths:[],warnings:[]}:collect(pick.filePaths);});
  handle('dropped',paths=>{if(!Array.isArray(paths))throw Error('Invalid drop.');return collect(paths);});
  handle('inspect',async file=>{const result=await core.call('inventory',{path:await selected(file)});approved.add(result.path);return result;});
  handle('preview',async file=>{await selected(file);const token=randomUUID();mediaTokens.set(token,file);return 'ki-media://file/'+token;});
  handle('pickArtwork',async()=>{const pick=await dialog.showOpenDialog(window,{title:'Choose front cover',properties:['openFile'],filters:[{name:'Cover image',extensions:['png','jpg','jpeg']}]});return pick.canceled?null:approve(pick.filePaths[0],true);});
  handle('chooseExportFolder',async options=>{
    if(writing)throw Error('Wait for the current save to finish.');
    if(options!==undefined && (typeof options!=='object'||typeof options.neutral_names!=='boolean'))throw Error('Invalid export options.');
    const pick=await dialog.showOpenDialog(window,{title:'Choose one folder for the batch',properties:['openDirectory','createDirectory']});if(pick.canceled)return null;
    const folder=await fs.realpath(pick.filePaths[0]);const token=randomUUID();
    if(exportFolders.size>=16)exportFolders.delete(exportFolders.keys().next().value);
    exportFolders.set(token,{folder,neutral:options?.neutral_names===true,index:0});return token;
  });
  handle('releaseExportFolder',token=>{exportFolders.delete(token);});
  handle('save',async value=>{
    mode.assertWritable();if(writing)throw Error('Another write is in progress.');const req=validateSave(value);writing=true;
    try {
      await selected(req.path);
      if(req.patch.artwork?.action==='replace'&&!artworkPaths.has(req.patch.artwork.path))throw Error('Choose replacement artwork with the artwork picker.');
      const batch=req.batch_token?exportFolders.get(req.batch_token):null;
      if(req.batch_token&&!batch)throw Error('Choose the export folder again.');delete req.batch_token;
      if(req.replace_original){const answer=await dialog.showMessageBox(window,{type:'warning',title:'Replace original?',message:'Replace '+path.basename(req.path)+'?',detail:'A verified backup will be saved beside the original in .ki-backups. The app will stop if verification fails.',buttons:['Cancel','Replace with backup'],defaultId:0,cancelId:0});if(answer.response!==1)return null;}
      else if(batch){req.output=await copyDestination(batch.folder,req.path,req.patch.policy!=='keep',batch.neutral,++batch.index);}
      else{const ext=path.extname(req.path);const privacy=req.patch.policy!=='keep';const pick=await dialog.showSaveDialog(window,{title:privacy?'Save a cleaned copy':'Save a metadata-edited copy',defaultPath:path.join(path.dirname(req.path),path.basename(req.path,ext)+(privacy?' private':' KI')+ext),filters:ext?[{name:'Same format',extensions:[ext.slice(1)]}]:undefined});if(pick.canceled||!pick.filePath)return null;req.output=pick.filePath;}
      const result=await core.call('save',req);approved.add(result.output);if(result.journal)historyTokens.add(result.journal);return result;
    }finally{finishWrite();}
  });
  handle('exportArtwork',async(file,index)=>{await selected(file);if(!Number.isInteger(index)||index<0)throw Error('Invalid artwork index.');const info=await core.call('inspect',{path:file});const artwork=info.artwork[index];if(!artwork)throw Error('Artwork no longer exists.');const ext=artwork.mime==='image/png'?'png':artwork.mime==='image/jpeg'?'jpg':'bin';const pick=await dialog.showSaveDialog(window,{title:'Extract embedded artwork',defaultPath:path.join(path.dirname(file),'cover.'+ext)});if(pick.canceled||!pick.filePath)return null;await core.call('export_artwork',{path:file,index,output:pick.filePath});return pick.filePath;});
  handle('exportJson',async(value,suggested)=>exportDocumentText(JSON.stringify(value,null,2),'json',suggested,'metadata snapshot'));
  handle('exportReport',async(value,format,suggested)=>exportDocumentText(reportText(value,format),format,suggested,'workspace report'));
  handle('presets',presetCollection);
  handle('savePreset',value=>withPresetWrite(async()=>{
    const preset=validatePreset(value),old=await customPresets(),next=[...old.filter(p=>p.id!==preset.id),preset];
    if(next.length+(await policyPresets.list()).rows.length>500)throw Error('The preset collection is limited to 500 templates.');
    await atomicJson(path.join(userDir,'presets.json'),next);return presetCollection();
  }));
  handle('deletePreset',id=>withPresetWrite(async()=>{
    if(typeof id!=='string'||id.startsWith('builtin-'))throw Error('The built-in preset cannot be deleted.');
    if(id.startsWith('org-')){
      const matched=/^org-([a-f0-9]{128}):[0-9]{1,3}$/.exec(id);if(!matched)throw Error('Invalid organization policy selection.');
      const answer=await dialog.showMessageBox(window,{type:'question',message:'Remove this complete organization policy pack?',detail:'All templates from this signed pack will be removed from this device. Media files are unchanged.',buttons:['Cancel','Remove pack'],defaultId:0,cancelId:0});if(answer.response!==1)return presetCollection();
      await policyPresets.remove([matched[1]]);
    }else{
      const next=(await customPresets()).filter(p=>p.id!==id);await atomicJson(path.join(userDir,'presets.json'),next);
    }
    return presetCollection();
  }));
  handle('exportPresets',async()=>{
    const rows=await customPresets();if(!rows.length)throw Error('Save a custom preset before exporting a team pack.');
    const pick=await dialog.showSaveDialog(window,{title:'Export team presets',defaultPath:'KI-Team-Presets.json',filters:[{name:'KI preset pack',extensions:['json']}]});if(pick.canceled||!pick.filePath)return null;
    const bytes=Buffer.from(JSON.stringify({application:'KI Metadata Workbench',schema_version:1,presets:rows},null,2),'utf8');
    try{await currentAuthority();await fs.writeFile(pick.filePath,bytes,{flag:'wx',mode:0o600});}finally{bytes.fill(0);}return pick.filePath;
  });
  handle('importPresets',()=>withPresetWrite(async()=>{
    const pick=await dialog.showOpenDialog(window,{title:'Import presets or a signed organization policy',properties:['openFile'],filters:[{name:'KI preset or policy pack',extensions:['json']}]});if(pick.canceled)return null;
    const accepted=await readPresetJson(pick.filePaths[0],async(value,bytes)=>{
      const plain=value&&value.application==='KI Metadata Workbench'&&value.schema_version===1&&
        !['schema','signatures','signature','statement','issuer','authority','suite','checkpoint'].some(key=>Object.hasOwn(value,key));
      if(plain){
        const rows=validatePresetPack(value),next=[...await customPresets(),...rows];
        if(next.length+(await policyPresets.list()).rows.length>500)throw Error('The preset collection is limited to 500 templates.');
        await atomicJson(path.join(userDir,'presets.json'),next);return true;
      }
      return policyPresets.importPacket(bytes,{localCount:(await customPresets()).length,
        confirm:async({publisher,count})=>{
          const answer=await dialog.showMessageBox(window,{type:'question',message:'Import signed organization templates?',detail:'Publisher: '+publisher+'\nTemplates: '+count+'. Each template still requires user selection. Original replacement retains its separate confirmation.',buttons:['Cancel','Import templates'],defaultId:0,cancelId:0});
          return answer.response===1;
        }});
    });
    return accepted?presetCollection():null;
  }));
  handle('doctor',()=>core.call('doctor'));
  handle('chooseTool',async name=>{
    if(!['ffmpeg','ffprobe','exiftool'].includes(name))throw Error('Unknown tool.');
    if(writing||core.pending.size)throw Error('Wait for the current operation to finish before changing tools.');
    writing=true;let candidate,selection;
    try{
      const pick=await dialog.showOpenDialog(window,{title:'Choose trusted '+name+' executable',properties:['openFile'],filters:process.platform==='win32'?[{name:'Executable',extensions:['exe']}]:undefined});
      if(pick.canceled)return null;
      const stat=await fs.lstat(pick.filePaths[0]);
      if(!stat.isFile()||stat.isSymbolicLink())throw Error('Choose an ordinary executable file.');
      selection=await desktopAuthority.admitTool(name,await fs.realpath(pick.filePaths[0]));
      const settings={...config,[name]:toolIdentity(selection)};
      candidate=createCore(settings);
      const status=await candidate.call('doctor');
      if(!status[name]?.available)throw Error('The selected '+name+' executable could not be opened. The previous selection is unchanged.');
      await atomicJson(path.join(userDir,'tools.json'),settings,{checkCurrent:()=>selection.checkCurrent()});
      const previous=core;core=candidate;candidate=null;config=settings;await previous.close();
      return status;
    }finally{try{await candidate?.close();}finally{try{await selection?.close();}finally{finishWrite();}}}
  });
  handle('reveal',async file=>{await selected(file);shell.showItemInFolder(file);});
  handle('history',async()=>{const rows=await core.call('history');for(const row of rows){if(row.journal)historyTokens.add(row.journal);approved.add(row.output);}return rows;});
  handle('restore',async journal=>{mode.assertWritable();if(!historyTokens.has(journal))throw Error('Select a journal from History.');if(writing)throw Error('Another write is in progress.');writing=true;try{const answer=await dialog.showMessageBox(window,{type:'warning',message:'Restore the complete original from its backup?',detail:'Newer changes block restoration. The current version receives another recovery backup.',buttons:['Cancel','Restore original'],defaultId:0,cancelId:0});if(answer.response!==1)return null;const result=await core.call('restore',{journal});approved.add(result.path);return result;}finally{finishWrite();}});
  ipcMain.on('ki:dirty',(event,value)=>{validateSender(event);dirty=!!value;});
}
if(singleInstance)app.whenReady().then(async()=>{
  desktopAuthority=await acquireRuntime();await currentAuthority();
  if(process.platform==='win32')app.setAppUserModelId('industries.kuykendall.metadata');
  userDir=app.getPath('userData');await fs.mkdir(userDir,{recursive:true,mode:0o700});userDir=await fs.realpath(userDir);config=await loadToolSettings();policyPresets=createPolicyPresets({directory:userDir,authority:desktopAuthority});core=createCore();
  session.defaultSession.setPermissionRequestHandler((_wc,_permission,callback)=>callback(false));
  session.defaultSession.setPermissionCheckHandler(()=>false);
  session.defaultSession.webRequest.onBeforeRequest({urls:['http://*/*','https://*/*','ws://*/*','wss://*/*']},(_details,callback)=>callback({cancel:true}));
  session.defaultSession.on('will-download',(event)=>event.preventDefault());
  protocol.handle('ki-media',async request=>{await currentAuthority();const url=new URL(request.url);const file=mediaTokens.get(url.pathname.slice(1));if(url.hostname!=='file'||!file||!approved.has(file))return new Response('Not allowed',{status:403});return net.fetch(pathToFileURL(file).href,{headers:request.headers});});
  window=new BrowserWindow({width:1540,height:980,minWidth:980,minHeight:700,backgroundColor:'#050506',title:'METADATA · Kuykendall Industries',icon:path.join(__dirname,'../assets/metadata-icon.png'),show:false,
    webPreferences:{preload:path.join(__dirname,'preload.cjs'),nodeIntegration:false,contextIsolation:true,sandbox:true,webSecurity:true,spellcheck:false}});
  window.webContents.setWindowOpenHandler(()=>({action:'deny'}));window.webContents.on('will-navigate',(event)=>event.preventDefault());
  window.on('close',event=>{if(writing){event.preventDefault();dialog.showMessageBoxSync(window,{type:'info',message:'A write is in progress. Close after it finishes.',buttons:['OK']});return;}
    if(dirty&&dialog.showMessageBoxSync(window,{type:'question',message:'Discard unsaved metadata changes?',buttons:['Keep editing','Discard and close'],defaultId:0,cancelId:0})===0)event.preventDefault();});
  const send=action=>window.webContents.send('ki:menu',action);
  Menu.setApplicationMenu(Menu.buildFromTemplate([{label:'File',submenu:[{label:'Add files…',accelerator:'CmdOrCtrl+O',click:()=>send('open')},{label:'Add folder…',click:()=>send('folder')},{type:'separator'},{label:'Save copy…',accelerator:'CmdOrCtrl+Shift+S',click:()=>send('save')},{label:'Replace original…',accelerator:'CmdOrCtrl+S',click:()=>send('replace')},{type:'separator'},{label:'Protected recovery…',click:()=>menuAction(protectedRecovery)},{label:'Export protected history records…',click:()=>menuAction(exportProtectedHistory)},{label:'Restore protected export…',click:()=>menuAction(restoreProtectedExport)},{label:'Remove unavailable organization policies…',click:()=>menuAction(removeUnavailablePolicies)},{type:'separator'},{role:'quit'}]},{label:'Edit',submenu:[{role:'undo'},{role:'redo'},{type:'separator'},{role:'cut'},{role:'copy'},{role:'paste'},{role:'selectAll'}]},{label:'View',submenu:[{label:'Command menu…',accelerator:'CmdOrCtrl+K',click:()=>send('commands')},{label:'History',click:()=>send('history')},{label:'Tools',click:()=>send('tools')},{role:'resetZoom'},{role:'zoomIn'},{role:'zoomOut'},{role:'togglefullscreen'}]},{label:'Help',submenu:[{label:'Legal & privacy',click:()=>send('legal')}]}]));
  await register();await currentAuthority();await window.loadURL(renderer);await currentAuthority();window.show();
}).catch(error=>{dialog.showErrorBox('KI Metadata Workbench',error.stack||error.message);app.quit();});
app.on('window-all-closed',()=>app.quit());
app.on('before-quit',event=>{
  if(writing){event.preventDefault();dialog.showMessageBoxSync(window,{type:'info',message:'A write is in progress. Close after it finishes.',buttons:['OK']});return;}
  if(quitting||(!core&&!desktopAuthority))return;
  event.preventDefault();quitting=true;
  void(async()=>{try{await core?.close();await desktopAuthority?.close();}
    catch(error){dialog.showErrorBox('KI Metadata Workbench',error.message||'The protected session could not be released.');}
    finally{app.quit();}})();
});
