using System.IO;
using System.Net;
using Pomogator.Vpn;
if (Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true" ||
    Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT")!="github-hosted")
    throw new Exception("Disposable stand only");
using var guard=LocalData.Lock();
byte[] marker=[1,2,3,4];
if(args.SequenceEqual(new[]{"unknown"}))
{
    if(File.Exists(LocalData.Profiles)||File.Exists(LocalData.TunRecovery)||File.Exists(LocalData.Recovery))
        throw new Exception("User data not empty");
    var profiles=Profiles.ParseList("vless://11111111-2222-4333-8444-555555555555@127.0.0.1:43185?security=none&type=tcp#UI-fixture-good\nvless://22222222-3333-4444-8555-666666666666@127.0.0.1:43186?security=none&type=tcp#UI-fixture-bad",false);
    LocalData.Save(LocalData.Profiles,profiles.ToArray());
    File.WriteAllBytes(LocalData.TunRecovery,marker);
}
else if(args.SequenceEqual(new[]{"clean"}))
{
    if(!File.ReadAllBytes(LocalData.TunRecovery).SequenceEqual(marker))
        throw new Exception("Unknown record changed");
    var peer=IPAddress.Parse("192.0.2.1");
    var baseline=TunWindows.Capture(peer);
    LocalData.Save(LocalData.TunRecovery,new TunRecovery(Guid.NewGuid(),peer.ToString(),baseline,TunConfig.Routes(peer),UseTap:true));
}
else throw new Exception("Unknown fixture");
Console.WriteLine("FIXTURE "+args[0]);
