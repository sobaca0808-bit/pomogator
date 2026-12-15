using System;
using System.Net;
using System.Security.Principal;

// Separate Framework process. The expected port is a constraint only.
// The actual proxy URI must come from Windows for this destination.
sealed class WindowsProbe : IWebProxy
{
    readonly IWebProxy system = WebRequest.GetSystemWebProxy();
    readonly int expected;
    bool used;
    WindowsProbe(int port) { expected = port; }
    public ICredentials Credentials { get { return null; } set { throw new NotSupportedException(); } }
    public Uri GetProxy(Uri target)
    {
        Uri chosen=system.GetProxy(target);
        if (chosen==null || chosen.Scheme!="http" || chosen.Host!="127.0.0.1" ||
            chosen.Port!=expected || chosen.UserInfo!="" || system.IsBypassed(target))
            throw new InvalidOperationException();
        used=true;
        return chosen;
    }
    public bool IsBypassed(Uri target) { GetProxy(target); return false; }
    static int Main(string[] args)
    {
        try {
            int port;
            if(args.Length!=1 || !int.TryParse(args[0],out port) || port<1 || port>65535) return 1;
            using(var identity=WindowsIdentity.GetCurrent())
                if (identity.User.Value!=Console.ReadLine()) return 2;
            var target=new Uri("https://dns.google/resolve?name=example.com&type=A");
            var gate=new WindowsProbe(port);
            try { gate.GetProxy(target); } catch { return 3; }
            gate.used=false;
            ServicePointManager.SecurityProtocol=SecurityProtocolType.Tls12;
            var request=(HttpWebRequest)WebRequest.Create(target);
            request.Proxy=gate;
            request.AllowAutoRedirect=false;
            request.Timeout=9000;
            request.ReadWriteTimeout=5000;
            request.CachePolicy=new System.Net.Cache.RequestCachePolicy(System.Net.Cache.RequestCacheLevel.NoCacheNoStore);
            using(var response=(HttpWebResponse)request.GetResponse())
            using(var stream=response.GetResponseStream())
                return gate.used && response.StatusCode==HttpStatusCode.OK && stream.ReadByte()>=0 ? 0 : 4;
        } catch {return 5;}
    }
}
