using System.Text.Json;
internal static class Components{
 public static HashSet<uint> Read(int index){
  using var doc=JsonDocument.Parse(Capture.Pm("list","--json"));
  var ids=new HashSet<uint>();
  void Walk(JsonElement value){
   if(value.ValueKind==JsonValueKind.Array){foreach(var v in value.EnumerateArray())Walk(v);return;}
   if(value.ValueKind!=JsonValueKind.Object)return;
   if(value.TryGetProperty("Id",out var key)&&key.ValueKind==JsonValueKind.Number&&key.TryGetUInt32(out uint id)&&
      value.TryGetProperty("Properties",out var props)&&props.ValueKind==JsonValueKind.Array)
    foreach(var p in props.EnumerateArray()){
     if(p.ValueKind!=JsonValueKind.Object||!p.TryGetProperty("Name",out var name)||name.ValueKind!=JsonValueKind.String)continue;
     if(name.GetString() is "ifIndex" or "Miniport ifIndex" && p.TryGetProperty("Value",out var val)&&int.TryParse(val.ToString(),out var i)&&i==index)ids.Add(id);
    }
   foreach(var child in value.EnumerateObject())if(child.Name is not ("Properties" or "Counters"))Walk(child.Value);
  }
  Walk(doc.RootElement);return ids;
 }
}