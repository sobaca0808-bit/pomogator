Console.OutputEncoding=System.Text.Encoding.UTF8;
var resolved=(await System.Net.Dns.GetHostAddressesAsync("cloudflare-dns.com",System.Net.Sockets.AddressFamily.InterNetwork)).First();
Environment.SetEnvironmentVariable("BENCH_ORIGIN",resolved.ToString());
if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true")return;
await NativeTunTests.Run(args[0]);
