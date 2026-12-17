using System.Runtime.InteropServices;
using System.Net;
using System.Diagnostics;
static class Trigger {
 [DllImport("iphlpapi.dll")] static extern uint GetExtendedTcpTable(IntPtr buffer, ref int length,bool sort,int family,int type,uint reserved);
 // Wait for the client process to own the target tuple. A synthetic stalled control check may precede it. No interaction with the socket.
 public static void WaitFor(int pid){
  var p=Marshal.AllocHGlobal(1048576);
  try{
   var timer=Stopwatch.StartNew();
   int addr=BitConverter.ToInt32(IPAddress.Parse("198.18.240.1").GetAddressBytes());
   while(timer.ElapsedMilliseconds<45000){
    int length=1048576;
    if(GetExtendedTcpTable(p,ref length,false,2,5,0)!=0)throw new IOException();
    var seen=DateTime.UtcNow;
    int rows=Marshal.ReadInt32(p);
    for(int i=0;i<rows;i++){
     int j=4+24*i,state=Marshal.ReadInt32(p,j);
     if(state!=3&&state!=5)continue;
     if(Marshal.ReadInt32(p,j+20)!=pid||Marshal.ReadInt32(p,j+4)!=addr||Marshal.ReadInt32(p,j+12)!=0x01010101||(ushort)IPAddress.NetworkToHostOrder(Marshal.ReadInt16(p,j+16))!=443)continue;
     Console.WriteLine($"OWNER pid={pid} port={(ushort)IPAddress.NetworkToHostOrder(Marshal.ReadInt16(p,j+8))} state={state} seen={seen:O}");
     return;
    }
    if(timer.ElapsedMilliseconds<350||timer.ElapsedMilliseconds>3000)Thread.Sleep(1);
    else {var tick=Stopwatch.GetTimestamp();while(Stopwatch.GetElapsedTime(tick).TotalMilliseconds<0.7)Thread.Yield();}
   }
   throw new TimeoutException();
  }finally{Marshal.FreeHGlobal(p);}
 }
}
