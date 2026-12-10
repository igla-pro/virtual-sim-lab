package lab.vsim;
import android.app.Activity;
import android.os.*;
import android.content.*;
import android.content.pm.PackageManager;
import android.telephony.TelephonyManager;
import android.telephony.euicc.EuiccManager;
import android.se.omapi.*;
import android.widget.*;
import java.io.*;
import java.util.*;
import java.util.concurrent.*;

public class MainActivity extends Activity {
 TextView output; Button scan; volatile SEService se; final ExecutorService worker=Executors.newSingleThreadExecutor();
 final String[] terms={"skyroam","silver_type","vsim","external_sim","externalsim","euicc","ccci","mtkril","mtk-ril","remote_sim","radio","rild","omapi","secure_element"};

 ProgressBar loader; TextView status; LinearLayout controls; boolean busy;
 @Override public void onCreate(Bundle b){
  super.onCreate(b);
  LinearLayout root=new LinearLayout(this);root.setOrientation(1);root.setPadding(24,48,24,24);setContentView(root);
  TextView title=new TextView(this);title.setText("VirtualSIM Lab 0.15");title.setTextSize(24);root.addView(title);
  controls=new LinearLayout(this);controls.setOrientation(1);root.addView(controls);
  addAction("Диагностика VSIM",()->runAllTests());
  addAction("Тест программной карты",()->{setBusy(true);worker.execute(()->{try{String r=localEuiccTest();runOnUiThread(()->output.setText(r));}finally{runOnUiThread(()->setBusy(false));}});});
  addAction("Экспорт библиотеки MediaTek",()->exportNative(47,"libmtk-fusion-ril-prop-vsim.so"));
  addAction("Экспорт политики SELinux",()->exportNative(48,"selinux-policy.bin"));
  addAction("Копировать результат",()->{((android.content.ClipboardManager)getSystemService(CLIPBOARD_SERVICE)).setPrimaryClip(ClipData.newPlainText("VirtualSIM report",output.getText()));Toast.makeText(this,"Скопировано",Toast.LENGTH_SHORT).show();});
  loader=new ProgressBar(this);loader.setIndeterminate(true);loader.setVisibility(android.view.View.GONE);root.addView(loader,new LinearLayout.LayoutParams(-1,64));
  status=new TextView(this);root.addView(status);
  ScrollView scroll=new ScrollView(this);output=new TextView(this);output.setTextIsSelectable(true);output.setText("Выберите тест. Shizuku должен быть запущен.");scroll.addView(output);root.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));
 }
 void addAction(String label,Runnable action){Button b=new Button(this);b.setText(label);controls.addView(b);b.setOnClickListener(v->action.run());}
 void setBusy(boolean value){busy=value;loader.setVisibility(value?android.view.View.VISIBLE:android.view.View.GONE);status.setText(value?"Выполняется…":"");for(int i=0;i<controls.getChildCount();i++)controls.getChildAt(i).setEnabled(!value);}
 String tlsReport(){StringBuilder b=new StringBuilder("TLS diagnostics — no HTTP requests, default trust validation\n");for(String host:new String[]{"gx-api.geniex.com","gr-api.gotii.com","api.sispir.com"}){java.net.InetAddress ip;try{ip=java.net.InetAddress.getByName(host);line(b,"\n"+host+" / "+ip.getHostAddress());}catch(Exception e){line(b,host+" DNS: "+e);continue;}for(String protocol:new String[]{"TLSv1.2","TLSv1.3"})for(boolean sni:new boolean[]{true,false}){String label=protocol+" SNI="+sni;try(java.net.Socket raw=new java.net.Socket()){raw.connect(new java.net.InetSocketAddress(ip,443),5000);raw.setSoTimeout(5000);javax.net.ssl.SSLSocketFactory factory=javax.net.ssl.SSLContext.getDefault().getSocketFactory();try(javax.net.ssl.SSLSocket sock=(javax.net.ssl.SSLSocket)factory.createSocket(raw,host,443,true)){sock.setEnabledProtocols(new String[]{protocol});javax.net.ssl.SSLParameters p=sock.getSSLParameters();p.setServerNames(sni?java.util.Collections.singletonList(new javax.net.ssl.SNIHostName(host)):java.util.Collections.emptyList());p.setEndpointIdentificationAlgorithm("HTTPS");sock.setSSLParameters(p);sock.startHandshake();javax.net.ssl.SSLSession session=sock.getSession();line(b,label+" OK "+session.getProtocol()+" "+session.getCipherSuite());java.security.cert.Certificate cert=session.getPeerCertificates()[0];if(cert instanceof java.security.cert.X509Certificate){java.security.cert.X509Certificate x=(java.security.cert.X509Certificate)cert;line(b,"  Subject: "+x.getSubjectX500Principal()+" / issuer: "+x.getIssuerX500Principal()+" / expires: "+x.getNotAfter());}}}catch(Exception e){line(b,label+" FAIL "+e);}}}return b.toString();}
 boolean match(String s){s=s.toLowerCase(Locale.ROOT);for(String t:terms)if(s.contains(t))return true;return false;}
 void line(StringBuilder b,String s){b.append(s).append('\n');}
 String inspect(){StringBuilder b=new StringBuilder();line(b,"VirtualSIM Lab 0.15 — read-only");line(b,Build.MANUFACTURER+" "+Build.MODEL+" / "+Build.DEVICE);line(b,"Android "+Build.VERSION.RELEASE+" SDK "+Build.VERSION.SDK_INT+" / "+Build.DISPLAY);line(b,"Hardware: "+Build.HARDWARE+" / "+Build.BOARD);if(Build.VERSION.SDK_INT>=31)line(b,"SoC: "+Build.SOC_MANUFACTURER+" "+Build.SOC_MODEL);PackageManager p=getPackageManager();for(String f:new String[]{"android.hardware.telephony.euicc","android.hardware.se.omapi.uicc","android.hardware.se.omapi.ese","android.hardware.se.omapi.sd"})line(b,f+": "+p.hasSystemFeature(f));try{EuiccManager e=getSystemService(EuiccManager.class);line(b,"EuiccManager enabled: "+(e!=null&&e.isEnabled()));}catch(Exception e){line(b,"EuiccManager: "+e.getClass().getSimpleName());}try{TelephonyManager t=getSystemService(TelephonyManager.class);line(b,"Active modem count: "+(Build.VERSION.SDK_INT>=30?t.getActiveModemCount():t.getPhoneCount()));}catch(Exception e){line(b,"Modem count unavailable: "+e);}
 line(b,"\nOMAPI:");CountDownLatch latch=new CountDownLatch(1);try{se=new SEService(this,Runnable::run,()->latch.countDown());if(latch.await(5,TimeUnit.SECONDS)&&se.isConnected()){android.se.omapi.Reader[] rr=se.getReaders();line(b,"Readers: "+rr.length);for(android.se.omapi.Reader r:rr){try{line(b,r.getName()+" present="+r.isSecureElementPresent());}catch(Exception e){line(b,r.getName()+": access restricted");}}}else line(b,"Connection timeout / unavailable");}catch(Exception e){line(b,"OMAPI: "+e.getClass().getSimpleName());}finally{if(se!=null){try{se.shutdown();}catch(Exception ignored){}se=null;}}
 line(b,"\nSelected system properties:");command(b,new String[]{"/system/bin/getprop"},true);line(b,"\nVisible vendor services:");command(b,new String[]{"/system/bin/service","list"},true);line(b,"\nVisible file names (not opened):");for(String path:new String[]{"/vendor/bin","/vendor/bin/hw","/vendor/lib","/vendor/lib64","/vendor/etc/init","/vendor/etc/vintf","/odm/bin/hw","/dev","/sys/class"}){try{String[] names=new File(path).list();if(names==null){line(b,path+": inaccessible or absent");continue;}int n=0;for(String name:names)if(match(name)){line(b,path+"/"+name);n++;}if(n==0)line(b,path+": no visible matching names");}catch(Exception e){line(b,path+": restricted");}}
 line(b,"\nRoot indicators (not executed): "+(new File("/system/bin/su").exists()||new File("/system/xbin/su").exists()));line(b,"No matching names does not prove absence. OMAPI reader visibility does not prove APDU access. No SIM commands sent; no identifiers or keys requested.");extended(b);line(b,packageDetails());return b.toString();}
 void command(StringBuilder b,String[] cmd,boolean filter){java.lang.Process p=null;try{p=new ProcessBuilder(cmd).redirectErrorStream(true).start();final java.lang.Process proc=p;ByteArrayOutputStream bytes=new ByteArrayOutputStream();Thread reader=new Thread(()->{try(InputStream in=proc.getInputStream()){byte[] buf=new byte[4096];int n;while((n=in.read(buf))!=-1){if(bytes.size()<262144)bytes.write(buf,0,n);}}catch(IOException ignored){}});reader.start();if(!p.waitFor(4,TimeUnit.SECONDS)){p.destroyForcibly();line(b,"Command timed out");}reader.join(1000);int count=0;for(String s:bytes.toString("UTF-8").split("\n")){String low=s.toLowerCase(Locale.ROOT);if(low.contains("imei")||low.contains("imsi")||low.contains("iccid")||low.contains("serial")||low.contains("msisdn")||low.contains("phone_number"))continue;if(!filter||match(s)||low.contains("denied")||low.contains("permission")){line(b,s);count++;}}if(count==0)line(b,"No visible matches");}catch(Exception e){line(b,"Unavailable: "+e.getClass().getSimpleName());}finally{if(p!=null)p.destroy();}}
 boolean simMatch(String s){if(s==null)return false;s=s.toLowerCase(Locale.ROOT);for(String t:new String[]{"vsim","virtualsim","virtual_sim","external_sim","externalsim","skyroam","euicc","tranradio","telephony","simmanager","simcard","remote_sim","remotesim","cloudsim","softsim"})if(s.contains(t))return true;return false;}
 void components(StringBuilder b,android.content.pm.ComponentInfo[] items,boolean all){if(items==null)return;for(android.content.pm.ComponentInfo c:items){if(!all&&!simMatch(c.name))continue;String perm="";if(c instanceof android.content.pm.ActivityInfo)perm=((android.content.pm.ActivityInfo)c).permission;else if(c instanceof android.content.pm.ServiceInfo)perm=((android.content.pm.ServiceInfo)c).permission;else if(c instanceof android.content.pm.ProviderInfo){android.content.pm.ProviderInfo p=(android.content.pm.ProviderInfo)c;perm="read="+p.readPermission+" write="+p.writePermission;}line(b,"  "+c.name+" exported="+c.exported+" enabled="+c.enabled+" permission="+perm);}}
 void extended(StringBuilder b){
 line(b,"\nLogical SIM slots (no identifiers):");try{TelephonyManager t=getSystemService(TelephonyManager.class);int n=Build.VERSION.SDK_INT>=30?t.getActiveModemCount():t.getPhoneCount();for(int i=0;i<Math.min(n,8);i++){try{line(b,"Slot "+i+" SIM state="+t.getSimState(i));}catch(Exception e){line(b,"Slot "+i+" restricted");}}}catch(Exception e){line(b,e.getClass().getSimpleName());}
 line(b,"\nVisible system package metadata:");PackageManager pm=getPackageManager();int flags=PackageManager.GET_ACTIVITIES|PackageManager.GET_SERVICES|PackageManager.GET_RECEIVERS|PackageManager.GET_PROVIDERS|PackageManager.GET_PERMISSIONS|PackageManager.MATCH_DISABLED_COMPONENTS;
 try{int count=0;for(android.content.pm.PackageInfo p:pm.getInstalledPackages(flags)){if(p.applicationInfo==null||(p.applicationInfo.flags&(android.content.pm.ApplicationInfo.FLAG_SYSTEM|android.content.pm.ApplicationInfo.FLAG_UPDATED_SYSTEM_APP))==0)continue;boolean all=simMatch(p.packageName);boolean found=all;for(android.content.pm.ComponentInfo[] group:new android.content.pm.ComponentInfo[][]{p.activities,p.services,p.receivers,p.providers})if(group!=null)for(android.content.pm.ComponentInfo c:group)if(simMatch(c.name))found=true;if(!found)continue;count++;line(b,p.packageName+" enabled="+p.applicationInfo.enabled);components(b,p.activities,all);components(b,p.services,all);components(b,p.receivers,all);components(b,p.providers,all);if(p.requestedPermissions!=null)for(int i=0;i<p.requestedPermissions.length;i++){String perm=p.requestedPermissions[i];if(simMatch(perm)||perm.contains("PHONE")||perm.contains("CARRIER")||perm.contains("SIM"))line(b,"  requested "+perm+" granted="+(p.requestedPermissionsFlags!=null&&(p.requestedPermissionsFlags[i]&android.content.pm.PackageInfo.REQUESTED_PERMISSION_GRANTED)!=0));}}line(b,"Matching packages: "+count);}catch(Exception e){line(b,"Package metadata: "+e.getClass().getSimpleName());}
 line(b,"\nOur permission status:");for(String perm:new String[]{"android.permission.READ_PHONE_STATE","android.permission.READ_PRIVILEGED_PHONE_STATE","android.permission.MODIFY_PHONE_STATE","android.permission.WRITE_EMBEDDED_SUBSCRIPTIONS"})line(b,perm+" granted="+(checkSelfPermission(perm)==PackageManager.PERMISSION_GRANTED));
 line(b,"\nRadio configuration metadata:");for(String path:new String[]{"/vendor/etc/init/mtkrild.rc","/vendor/etc/init/vendor.transsion.hardware.tranradionet.rc","/vendor/etc/vintf/manifest.xml","/odm/etc/vintf/manifest.xml"}){line(b,path);try(BufferedReader rd=new BufferedReader(new FileReader(path))){String s;int n=0;while((s=rd.readLine())!=null&&n<80){String low=s.toLowerCase(Locale.ROOT);if((simMatch(s)||low.contains("mtkradio")||low.contains("rild"))&&!low.contains("password")&&!low.contains("token")&&!low.contains("key")&&!low.contains("imei")&&!low.contains("imsi")&&!low.contains("iccid")){line(b,s.trim());n++;}}}catch(Exception e){line(b,"Unavailable: "+e.getClass().getSimpleName());}}
 line(b,"Metadata only: no hidden components launched, no Binder calls to vendor interfaces, no SIM commands.");
 }

 void probe(String cls){final Intent intent=new Intent().setClassName(cls.startsWith("com.transtech.")?"com.transtech.geniex":"com.geniex.vsimhelper",cls);final ServiceConnection connection=new ServiceConnection(){public void onServiceConnected(ComponentName name,IBinder binder){try{output.append("\n"+cls+" Binder descriptor: "+binder.getInterfaceDescriptor());}catch(Exception e){output.append("\n"+e);} }public void onServiceDisconnected(ComponentName name){output.append("\nDisconnected");}public void onNullBinding(ComponentName name){output.append("\nNull binding");}};try{boolean ok=bindService(intent,connection,0);output.append("\n"+cls+" bind existing service: "+ok);if(ok)new Handler(Looper.getMainLooper()).postDelayed(()->{try{unbindService(connection);}catch(Exception ignored){}},5000);}catch(Exception e){output.append("\n"+e);}}
 void exportHelper(){try{android.content.pm.ApplicationInfo info=getPackageManager().getApplicationInfo("com.geniex.vsimhelper",0);Intent i=new Intent(Intent.ACTION_CREATE_DOCUMENT).setType("application/vnd.android.package-archive").addCategory(Intent.CATEGORY_OPENABLE).putExtra(Intent.EXTRA_TITLE,"vsimhelper.apk");startActivityForResult(i,42);}catch(Exception e){output.append("\n"+e);}}
 @Override protected void onActivityResult(int request,int result,Intent data){super.onActivityResult(request,result,data);if(request==45){if(result==RESULT_OK&&data!=null&&data.getData()!=null){try(OutputStream o=getContentResolver().openOutputStream(data.getData())){o.write(output.getText().toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));}catch(Exception e){output.append("\n"+e);}}return;}if((request!=42&&request!=43&&request!=44&&request!=46&&request!=47&&request!=48)||result!=RESULT_OK||data==null||data.getData()==null)return;final android.net.Uri uri=data.getData();if(request==47||request==48){exportViaShell(request,uri);return;}worker.execute(()->{try{String path=request==48?"/sys/fs/selinux/policy":request==46?"/system/bin/osi_bin":request==47?"/vendor/lib64/libmtk-fusion-ril-prop-vsim.so":request==44?"/system/framework/telephony-common.jar":getPackageManager().getApplicationInfo(request==43?"com.transtech.geniex":"com.geniex.vsimhelper",0).sourceDir;long total=0;try(InputStream in=new FileInputStream(path);OutputStream out=getContentResolver().openOutputStream(uri)){if(out==null)throw new IOException("No output stream");byte[] buf=new byte[8192];int n;while((n=in.read(buf))!=-1){out.write(buf,0,n);total+=n;}}final long size=total;runOnUiThread(()->output.append("\nExported "+size+" bytes"));}catch(Exception e){runOnUiThread(()->output.append("\nExport failed: "+e));}});}


 void exportPackage(String pkg,int req){try{getPackageManager().getApplicationInfo(pkg,0);startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT).setType("application/vnd.android.package-archive").addCategory(Intent.CATEGORY_OPENABLE).putExtra(Intent.EXTRA_TITLE,"geniex.apk"),req);}catch(Exception e){output.append("\n"+e);}}
 String packageDetails(){StringBuilder b=new StringBuilder();PackageManager pm=getPackageManager();for(String pkg:new String[]{"com.transtech.geniex","com.geniex.vsimhelper"}){line(b,pkg);try{android.content.pm.PackageInfo p=pm.getPackageInfo(pkg,PackageManager.GET_SIGNING_CERTIFICATES|PackageManager.GET_PERMISSIONS|PackageManager.GET_ACTIVITIES|PackageManager.GET_SERVICES|PackageManager.GET_RECEIVERS|PackageManager.GET_PROVIDERS);line(b,"Version: "+p.versionName+" / "+p.getLongVersionCode());line(b,"Split APK count: "+(p.applicationInfo.splitSourceDirs==null?0:p.applicationInfo.splitSourceDirs.length));if(p.signingInfo!=null)for(android.content.pm.Signature sig:p.signingInfo.getApkContentsSigners()){byte[] hash=java.security.MessageDigest.getInstance("SHA-256").digest(sig.toByteArray());StringBuilder h=new StringBuilder();for(byte x:hash)h.append(String.format(Locale.ROOT,"%02x",x&255));line(b,"SHA256: "+h);}if(p.requestedPermissions!=null)for(int i=0;i<p.requestedPermissions.length;i++)line(b,p.requestedPermissions[i]+" granted="+(p.requestedPermissionsFlags!=null&&(p.requestedPermissionsFlags[i]&2)!=0));components(b,p.activities,true);components(b,p.services,true);components(b,p.receivers,true);components(b,p.providers,true);}catch(Exception e){line(b,e.toString());}}return b.toString();}
 boolean monitoring=false;
 void monitor(){if(monitoring)return;monitoring=true;output.setText("VSIM monitor: 60 seconds, changes only\n");worker.execute(()->{String previous="";try{for(long end=android.os.SystemClock.elapsedRealtime()+60000;android.os.SystemClock.elapsedRealtime()<end&&!isDestroyed();){StringBuilder b=new StringBuilder();String now=vsimSnapshot();if(!now.equals(previous)){final String msg="\n"+new java.util.Date()+"\n"+now;runOnUiThread(()->output.append(msg));previous=now;}Thread.sleep(1000);}}catch(Exception e){runOnUiThread(()->output.append("\n"+e));}finally{runOnUiThread(()->{monitoring=false;output.append("\nMonitor finished");});}});}

 String vsimSnapshot(){StringBuilder raw=new StringBuilder(),b=new StringBuilder();command(raw,new String[]{"/system/bin/getprop"},false);for(String s:raw.toString().split("\n")){String low=s.toLowerCase(Locale.ROOT);if((low.startsWith("[sys.skyroam.")||low.startsWith("[persist.sys.skyroam.")||low.startsWith("[ro.tran_silver_type]")||low.startsWith("[ro.boot.product.vendor.sku]")||low.startsWith("[ro.soc.manufacturer]"))&&!low.matches(".*(token|password|secret|key|account|deviceid|userid|session|auth|uuid|macaddr).*"))line(b,s);}return b.toString();}
 String cloudDetails(){StringBuilder b=new StringBuilder();try{android.content.pm.ProviderInfo p=getPackageManager().resolveContentProvider("com.hoffnung.cloudControl.RemoteConfigProvider",0);line(b,p==null?"CloudControl provider not visible":"CloudControl: "+p.packageName+" exported="+p.exported+" readPermission="+p.readPermission);}catch(Exception e){line(b,e.toString());}return b.toString();}

 void readApi(){output.setText("IVsimManager diagnostics\n");worker.execute(()->{StringBuilder b=new StringBuilder();try(android.database.Cursor cursor=getContentResolver().query(android.net.Uri.parse("content://com.hoffnung.cloudControl.RemoteConfigProvider/config/os_tran_silver_type"),null,null,null,null)){int col=cursor==null?-1:cursor.getColumnIndex("os_tran_silver_type");line(b,cursor!=null&&col>=0&&cursor.moveToFirst()?"CloudControl os_tran_silver_type="+cursor.getInt(col):"CloudControl: no value");}catch(Exception e){line(b,"CloudControl: "+e.getClass().getSimpleName());}runOnUiThread(()->output.append(b.toString()));});final ServiceConnection conn=new ServiceConnection(){public void onServiceConnected(ComponentName n,IBinder binder){worker.execute(()->{StringBuilder b=new StringBuilder();try{String desc=binder.getInterfaceDescriptor();if(!"com.transtech.geniex.IVsimManager".equals(desc))throw new IllegalStateException("Unexpected descriptor");for(int code:new int[]{4,5}){Parcel in=Parcel.obtain(),out=Parcel.obtain();try{in.writeInterfaceToken(desc);if(!binder.transact(code,in,out,0)){line(b,"Transaction "+code+": unsupported");continue;}out.readException();String raw=out.readString();if(raw==null||raw.isEmpty()){line(b,"Transaction "+code+": empty");continue;}org.json.JSONObject j=new org.json.JSONObject(raw);if(code==4)line(b,"State="+j.optInt("state",-999)+" code="+j.optInt("code",-999));else line(b,"Maintenance start="+j.optLong("startTime",-1)+" end="+j.optLong("endTime",-1));}catch(Exception e){line(b,"Transaction "+code+": "+e.getClass().getSimpleName());}finally{in.recycle();out.recycle();}}}catch(Exception e){line(b,e.getClass().getSimpleName());}runOnUiThread(()->output.append(b.toString()));});}public void onServiceDisconnected(ComponentName n){output.append("\nDisconnected");}};try{boolean ok=bindService(new Intent().setClassName("com.transtech.geniex","com.transtech.geniex.VsimService"),conn,0);output.append("Bind existing: "+ok+"\n");if(ok)new Handler(Looper.getMainLooper()).postDelayed(()->{try{unbindService(conn);}catch(Exception ignored){}},15000);}catch(Exception e){output.append(e.getClass().getSimpleName());}}

 boolean searching=false;
 void findVsim(){if(searching)return;searching=true;output.setText("Scanning readable system files (read-only)\n");worker.execute(()->{int[] stats=new int[3];HashSet<String> seen=new HashSet<>();try{for(String root:new String[]{"/vendor/lib","/vendor/lib64","/vendor/bin","/vendor/etc","/system/lib64","/system/framework","/system_ext","/product","/odm"}){runOnUiThread(()->output.append("\nScanning "+root+"\n"));walkVsim(new File(root),seen,stats,0);}}finally{runOnUiThread(()->{searching=false;output.append("\nFinished: files="+stats[0]+" inaccessible="+stats[1]+" matches="+stats[2]);});}});}
 void walkVsim(File f,HashSet<String> seen,int[] stats,int depth){if(depth>18||isDestroyed())return;try{String canonical=f.getCanonicalPath();if(!seen.add(canonical))return;if(f.isDirectory()){File[] children=f.listFiles();if(children==null){stats[1]++;return;}for(File child:children)walkVsim(child,seen,stats,depth+1);return;}if(!f.isFile())return;String name=f.getName().toLowerCase(Locale.ROOT);if(name.endsWith(".apk")||name.endsWith(".jar")||name.endsWith(".zip")){try(java.util.zip.ZipFile z=new java.util.zip.ZipFile(f)){Enumeration<? extends java.util.zip.ZipEntry> entries=z.entries();while(entries.hasMoreElements()){java.util.zip.ZipEntry e=entries.nextElement();if(!e.isDirectory()&&(e.getName().endsWith(".dex")||e.getName().endsWith(".so")||e.getName().endsWith(".xml")))try(InputStream in=z.getInputStream(e)){scanVsim(in,f+"!"+e.getName(),stats);}}} }else{try(InputStream in=new FileInputStream(f)){scanVsim(in,f.toString(),stats);}}stats[0]++;if(stats[0]%200==0){int count=stats[0];runOnUiThread(()->output.append("Files scanned: "+count+"\n"));}}catch(Exception e){stats[1]++;}}
 void scanVsim(InputStream in,String path,int[] stats)throws IOException{String[] needles={"sys.skyroam.vsim_support","vsim_support","vsim.support"};byte[] buf=new byte[65536];String tail="";long offset=0;boolean[] found=new boolean[needles.length];int n;while(!isDestroyed()&&(n=in.read(buf))!=-1){String chunk=tail+new String(buf,0,n,java.nio.charset.StandardCharsets.ISO_8859_1);for(int i=0;i<needles.length;i++){if(found[i])continue;int at=chunk.indexOf(needles[i]);if(at>=0){found[i]=true;stats[2]++;String msg=path+" @ "+(offset-tail.length()+at)+" : "+needles[i]+"\n";runOnUiThread(()->output.append(msg));}}offset+=n;tail=chunk.substring(Math.max(0,chunk.length()-64));}}

 void shPermission(){try{if(!rikka.shizuku.Shizuku.pingBinder()){output.setText("Shizuku unavailable");return;}if(rikka.shizuku.Shizuku.checkSelfPermission()==PackageManager.PERMISSION_GRANTED){output.setText("Shizuku permission granted");return;}rikka.shizuku.Shizuku.requestPermission(90);output.setText("Approve Shizuku permission, then press report.");}catch(Exception e){output.setText(e.toString());}}
 String shCommand(String cmd)throws Exception{
 java.lang.reflect.Method m=rikka.shizuku.Shizuku.class.getDeclaredMethod("newProcess",String[].class,String[].class,String.class);m.setAccessible(true);
 java.lang.Process p=(java.lang.Process)m.invoke(null,new String[]{"/system/bin/sh","-c",cmd},null,null);
 ByteArrayOutputStream b=new ByteArrayOutputStream();Thread t=new Thread(()->{try(InputStream in=p.getInputStream()){byte[] a=new byte[4096];int n;while((n=in.read(a))!=-1)if(b.size()<524288)b.write(a,0,n);}catch(Exception ignored){}});t.start();FutureTask<Integer> done=new FutureTask<>(()->p.waitFor());Thread waiter=new Thread(done);waiter.setDaemon(true);waiter.start();try{done.get(15,TimeUnit.SECONDS);}catch(TimeoutException e){p.destroy();throw new IOException("Shizuku command timed out",e);}finally{t.join(1000);}return b.toString("UTF-8");
 }
 void shReport(boolean live){try{if(!rikka.shizuku.Shizuku.pingBinder()||rikka.shizuku.Shizuku.checkSelfPermission()!=PackageManager.PERMISSION_GRANTED){shPermission();return;}}catch(Exception e){output.setText(e.toString());return;}output.setText("Shizuku read-only diagnostics\n");worker.execute(()->{try{String previous="";for(int i=0;i<(live?60:1)&&!isDestroyed();i++){String now=shCommand("id; getprop | grep -iE 'skyroam|external[._]sim|vsim' | grep -ivE 'imei|imsi|iccid|token|secret|password|account|session|key'; pidof com.transtech.geniex com.geniex.vsimhelper");if(!now.equals(previous)){String msg=now;runOnUiThread(()->output.append("\n"+msg));previous=now;}if(live)Thread.sleep(1000);}String logs=shCommand("logcat -b radio -d -t 3000 -v brief | grep -iE 'ExternalSimMgr|RIL_REQUEST_VSIM_NOTIFICATION|RtcVsim|RmcVsim' | grep -ivE 'imei|imsi|iccid|token|secret|password|apdu|key'");runOnUiThread(()->output.append("\nRadio events (review before sharing):\n"+logs));}catch(Exception e){runOnUiThread(()->output.append("\nShizuku command failed: "+e));}});}
 
 void runAllTests(){
  try{if(!rikka.shizuku.Shizuku.pingBinder()||rikka.shizuku.Shizuku.checkSelfPermission()!=PackageManager.PERMISSION_GRANTED){shPermission();return;}}catch(Exception e){output.setText(e.toString());return;}
  setBusy(true);output.setText("VirtualSIM Lab 0.15 — read-only tests\n");
  worker.execute(()->{
   String[][] tests={
    {"Shell identity / SELinux","id; getenforce"},
    {"VSIM state","getprop | grep -E '^\\[(sys.skyroam.(vsim|ifname|osi.status|osi.type|osi.start.type|support|sim.slot)|vendor.gsm.external.sim|gsm.sim.state|ro.vendor.mtk_external_sim)' | grep -ivE 'imei|imsi|iccid|key|token|secret|password|auth'"},
    {"eUICC features","pm list features | grep -Ei 'euicc|omapi|esim'"},
    {"HAL instances","lshal 2>/dev/null | grep -Ei 'secure_element|radio.config'"},
    {"Processes / SELinux labels","ps -AZ | grep -Ei 'osi_bin|silverhelper|gotii|vsim|mtkrild'"},
    {"SELinux policy metadata","ls -lZ /sys/fs/selinux/policy /system/bin/osi_bin /vendor/lib64/libmtk-fusion-ril-prop-vsim.so 2>&1"},
    {"Socket owner visibility","ss -xlp 2>&1 | grep -Ei 'vsim-adaptor|silversocket|denied|not permitted'"},
    {"Socket metadata only","cat /proc/net/unix | grep -Ei 'vsim-adaptor|silversocket'"},
    {"Network interface state","iface=$(getprop sys.skyroam.ifname.vsim); echo VSIM-interface=$iface; case $iface in ccmni[0-9]*) ip link show $iface 2>&1;; *) echo No-active-interface;; esac"},
    {"System service names","service list | grep -Ei 'euicc|secure_element|isub|phone'"},
    {"Vendor manifest metadata","grep -iE 'secure_element|<instance>SIM[1-4]|<instance>eSE' /odm/etc/vintf/manifest_tsts.xml /vendor/etc/vintf/manifest.xml 2>/dev/null"},
    {"Radio event counts only","logcat -b radio -d -t 3000 | grep -Eic 'ERSAAUTH|ExternalSimMgr|RmcVsim|RtcVsim'"},
    {"Readable component paths","find /vendor/bin /system/bin /vendor/lib64 /system_ext/bin /odm/bin -iname '*vsim*' -o -iname 'osi_bin' 2>/dev/null"}
   };
   for(String[] test:tests){if(isDestroyed())return;String result;try{result=shCommand(test[1]);if(result.trim().isEmpty())result="No visible output (absent or restricted)";}catch(Exception e){result="Unavailable: "+e.getClass().getSimpleName();}final String msg="\n["+test[0]+"]\n"+result+"\n";runOnUiThread(()->output.append(msg));}
   runOnUiThread(()->{output.append("\nFinished. No socket connections, APDU commands, property changes or service restarts. Review before sharing.\n");setBusy(false);});
  });
 }

 void exportNative(int req,String name){if(!rikka.shizuku.Shizuku.pingBinder()||rikka.shizuku.Shizuku.checkSelfPermission()!=PackageManager.PERMISSION_GRANTED){shPermission();return;}startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT).setType("application/octet-stream").addCategory(Intent.CATEGORY_OPENABLE).putExtra(Intent.EXTRA_TITLE,name),req);}
 static final class MockCard {
  boolean selected=false;
  String exchange(String apdu){
   if(apdu.equals("00A4040010A0000005591010FFFFFFFF8900000100")){selected=true;return "9000";}
   if(!selected)return "6985";
   if(apdu.equals("80CA9F7E00"))return "6A88";
   return "6D00";
  }
 }
 String localEuiccTest(){
  StringBuilder b=new StringBuilder("Local mock card / crypto smoke test — NOT a compliant eUICC\n");
  MockCard card=new MockCard();
  line(b,"Before SELECT: "+("6985".equals(card.exchange("80CA9F7E00"))?"PASS":"FAIL"));
  line(b,"Mock SELECT ISD-R: "+("9000".equals(card.exchange("00A4040010A0000005591010FFFFFFFF8900000100"))?"PASS":"FAIL"));
  line(b,"Unsupported instruction: "+("6D00".equals(card.exchange("00FF000000"))?"PASS":"FAIL"));
  try{
   javax.crypto.Cipher cipher=javax.crypto.Cipher.getInstance("AES/ECB/NoPadding");
   byte[] key=new byte[16], plain=new byte[16];
   cipher.init(javax.crypto.Cipher.ENCRYPT_MODE,new javax.crypto.spec.SecretKeySpec(key,"AES"));
   byte[] expected={(byte)0x66,(byte)0xe9,0x4b,(byte)0xd4,(byte)0xef,(byte)0x8a,0x2c,0x3b,(byte)0x88,0x4c,(byte)0xfa,0x59,(byte)0xca,0x34,0x2b,0x2e};
   line(b,"AES known-answer test: "+(java.util.Arrays.equals(expected,cipher.doFinal(plain))?"PASS":"FAIL"));
   java.security.KeyPairGenerator gen=java.security.KeyPairGenerator.getInstance("EC");
   gen.initialize(new java.security.spec.ECGenParameterSpec("secp256r1"));
   java.security.KeyPair pair=gen.generateKeyPair();
   byte[] challenge=new byte[32];new java.security.SecureRandom().nextBytes(challenge);
   java.security.Signature sig=java.security.Signature.getInstance("SHA256withECDSA");
   sig.initSign(pair.getPrivate());sig.update(challenge);byte[] signature=sig.sign();
   sig.initVerify(pair.getPublic());sig.update(challenge);
   line(b,"ECDSA local sign/verify: "+(sig.verify(signature)?"PASS":"FAIL"));
   challenge[0]^=1;sig.initVerify(pair.getPublic());sig.update(challenge);
   line(b,"ECDSA modified challenge rejection: "+(!sig.verify(signature)?"PASS":"FAIL"));
  }catch(Exception e){line(b,"Crypto test failed: "+e);}
  line(b,"No GSMA certificates, profile download, real APDU transport or modem integration implemented. No production keys used.");
  return b.toString();
 }

 void exportViaShell(int req,android.net.Uri uri){
  setBusy(true);
  worker.execute(()->{
   java.lang.Process p=null;
   try{
    String path=req==48?"/sys/fs/selinux/policy":"/vendor/lib64/libmtk-fusion-ril-prop-vsim.so";
    java.lang.reflect.Method m=rikka.shizuku.Shizuku.class.getDeclaredMethod("newProcess",String[].class,String[].class,String.class);m.setAccessible(true);
    p=(java.lang.Process)m.invoke(null,new String[]{"/system/bin/cat",path},null,null);
    ByteArrayOutputStream bytes=new ByteArrayOutputStream();
    try(InputStream in=p.getInputStream()){byte[] buf=new byte[8192];int n;while((n=in.read(buf))!=-1){bytes.write(buf,0,n);if(bytes.size()>8000000)throw new IOException("Size limit");}}
    if(p.waitFor()!=0||bytes.size()==0)throw new IOException("Shell cannot read file");
    try(OutputStream out=getContentResolver().openOutputStream(uri)){if(out==null)throw new IOException("No output stream");bytes.writeTo(out);}
    final int size=bytes.size();runOnUiThread(()->output.setText("Exported via Shizuku: "+size+" bytes"));
   }catch(Exception e){runOnUiThread(()->output.setText("Export failed: "+e));}
   finally{if(p!=null)p.destroy();runOnUiThread(()->setBusy(false));}
  });
 }
}
