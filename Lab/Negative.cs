using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using AckReadOffline;
static class Negative {
 [StructLayout(LayoutKind.Sequential)]struct Sid {public IntPtr p;public uint attr;}
 [DllImport("advapi32.dll",SetLastError=true)]
 static extern bool CreateRestrictedToken(SafeAccessTokenHandle source,uint flags,uint count,ref Sid deny,uint n,IntPtr priv,uint m,IntPtr restrict,out SafeAccessTokenHandle token);
 public static void Tests(){
  if(!Observer.Admin())throw new Exception("admin setup");
  byte[] data=new byte[128];new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null).GetBinaryForm(data,0);
  var sid=new Sid{p=Marshal.AllocHGlobal(128)};
  try{
   Marshal.Copy(data,0,sid.p,128);
   using var identity=WindowsIdentity.GetCurrent();
   if(!CreateRestrictedToken(identity.AccessToken,1,1,ref sid,0,IntPtr.Zero,0,IntPtr.Zero,out var tok))throw new Exception("restricted");
   using(tok)if(WindowsIdentity.RunImpersonated(tok,Observer.Admin))throw new Exception("admin accepted");
   Console.WriteLine("TEST restricted token pass");
  }finally{Marshal.FreeHGlobal(sid.p);}
  var e=new TcpEvidence(false,new Spec("case",DateTime.UtcNow,1111,1));
  e.Read(()=>throw new InvalidDataException());
  var ok=new Session("","",0,0,0);
  if(Evidence.Reliable(e,ok))throw new Exception();
  e=new TcpEvidence(false,new Spec("case",DateTime.UtcNow,1111,1)){frames=1,complete=true};
  if(!Evidence.Reliable(e,ok)||Evidence.Reliable(e,ok with{Events=1})||Evidence.Reliable(e,null))throw new Exception();
  Console.WriteLine("TEST incomplete and loss injected pass");
 }
}
