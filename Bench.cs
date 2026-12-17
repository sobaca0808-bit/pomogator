if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true")return;
await NativeTunTests.Run(args[0]);
