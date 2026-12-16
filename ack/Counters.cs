using System.Text.Json;
using System.Text.RegularExpressions;
namespace Pomogator.Vpn;
internal partial class Trial
{
    static IEnumerable<JsonElement> Components(JsonElement e){
        if(e.ValueKind==JsonValueKind.Array){foreach(var x in e.EnumerateArray())foreach(var y in Components(x))yield return y;}
        if(e.ValueKind!=JsonValueKind.Object)yield break;
        if(e.TryGetProperty("Id",out _))yield return e;
        foreach(var x in e.EnumerateObject())if(x.Name!="Properties"&&x.Name!="Counters")foreach(var y in Components(x.Value))yield return y;
    }
    static string Driver(JsonElement c){
        if(c.ValueKind==JsonValueKind.Object&&c.TryGetProperty("DriverName",out var driver)&&
           Regex.IsMatch(driver.ToString(),@"^[a-zA-Z0-9._-]{1,48}\.sys$",RegexOptions.IgnoreCase))return driver.ToString();
        return "имя скрыто";
    }
    static Dictionary<string,(long p,long b)> CountsFor(string json,uint id){
        var r=new Dictionary<string,(long,long)>();
        using var doc=JsonDocument.Parse(json,new JsonDocumentOptions {AllowTrailingCommas=true});
        foreach(var c in Components(doc.RootElement).Where(v=>v.GetProperty("Id").ToString()==id.ToString())){
            if(!c.TryGetProperty("Counters",out var counts)||counts.ValueKind!=JsonValueKind.Array)continue;
            int edge=0;
            foreach(var item in counts.EnumerateArray()){
                edge++;
                if(item.ValueKind!=JsonValueKind.Object||!item.TryGetProperty("Type",out var type)||type.ToString() is not ("Flows" or "Drops"))continue;
                foreach(var side in new[]{"Inbound","Outbound"}){
                    if(item.ValueKind!=JsonValueKind.Object||!item.TryGetProperty(side,out var v)||v.ValueKind!=JsonValueKind.Object||!v.TryGetProperty("Packets",out var p)||!v.TryGetProperty("Bytes",out var b))continue;
                    var key=edge+" "+type+" "+side;
                    if(long.TryParse(p.ToString(),out var packets)&&long.TryParse(b.ToString(),out var bytes))r.TryAdd(key,(packets,bytes));
                }
            }
        }
        return r;
    }
    void Summary(TcpEvidence a){
        report.AppendLine("PktMon · прирост наблюдений фильтра 1.1.1.1 TCP 443 · пакеты/байты. Номер строки счётчика не равен EdgeId.");
        try{
            using var doc=JsonDocument.Parse(cap.map);
            var map=Components(doc.RootElement).ToArray();
            if(!a.Components.Any())report.AppendLine("Нет привязанных компонентов · не измерено");
            foreach(var id in a.Components.Take(24)){
                report.Append($"C{id} "+Driver(map.FirstOrDefault(c=>c.GetProperty("Id").GetUInt32()==id))+" · ");
                var pre=CountsFor(cap.before,id);var post=CountsFor(cap.counters,id);
                var keys=pre.Keys.Union(post.Keys).ToArray();
                if(keys.Length==0){report.AppendLine("не измерено");continue;}
                var totals=new List<string>();
                foreach(var key in keys){
                    if(!pre.TryGetValue(key,out var l)||!post.TryGetValue(key,out var r)||r.p<l.p||r.b<l.b){totals.Add(key+" не измерено");continue;}
                    if(l!=r)totals.Add($"{key} {r.p-l.p}/{r.b-l.b}");
                }
                report.AppendLine($"из {keys.Length} строк нулевые дельты опущены · "+string.Join("; ",totals));
            }
        }catch(Exception e){report.AppendLine("Карта или счётчики · не измерено · "+e.GetType().Name);
            if(test=="ok")report.AppendLine($"CI sizes {cap.before.Length}/{cap.counters.Length} · "+e.StackTrace?.Split(" in D:")[0].Split('\n')[0]);}
    }
}
