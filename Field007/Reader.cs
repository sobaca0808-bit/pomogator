using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Xml.Linq;
using System.Text;
namespace AckReadOffline;

internal sealed record Spec(string Id,DateTime Start,int Port,int Adapter,string Remote="1.1.1.1",int Target=443,string? Inner=null,DateTime? Until=null);
internal sealed record Row(string Provider,DateTime? Time,Func<string> Xml);
internal sealed partial class TcpEvidence(bool nd,Spec spec)
{
    internal const string PM="Microsoft-Windows-PktMon", NC="Microsoft-Windows-NDIS-PacketCapture";
    internal record Sample(string Local,bool Back,uint Seq,uint Ack,byte Flags,int Len,DateTime Time,string Kind);
    internal readonly List<Sample> samples=new();
    string stage="открытие ETL";
    internal int total,providers,inWindow,frames,bad,unparsed;
    internal bool complete,limited;
    internal string error="";
    internal Sample? seg,ack;
    internal string? local;
    int badIf;
    internal bool overflow;
    internal uint comp,why,edgeId;
    internal ulong packet;
    internal bool drop;
    internal readonly List<(uint comp,ulong packet,uint edgeId,uint why,bool drop)> meta=new();
    static ulong Num(string? v){
      if(v==null)return 0;
      if(v.StartsWith("0x",StringComparison.OrdinalIgnoreCase))return ulong.TryParse(v.AsSpan(2),System.Globalization.NumberStyles.HexNumber,null,out var h)?h:0;
      return ulong.TryParse(v,out var n)?n:0;
    }
    readonly List<string> failures=new();
    void Record(string addr,bool back,uint seq,uint ack,byte flags,int len,DateTime ts,string kind="-"){
        if(spec.Inner!=null && addr!=spec.Inner)return;
        if(samples.Count>=50000){overflow=true;return;}
        meta.Add((comp,packet,edgeId,why,drop));
        samples.Add(new(addr,back,seq,ack,flags,len,ts,kind));
    }
    void Fault(Exception ex){
        int code=ex.HResult;
        bad++;
        if(failures.Count<4)failures.Add($"позиция {(stage=="чтение события ETL"?total+1:total)} · {stage} · {ex.GetType().Name} 0x{code:X8}");
    }
    internal void FileRead(string path){
        try{
            stage="проверка файла";
            var info=new FileInfo(path);
            if((File.GetAttributes(path) & (FileAttributes.ReparsePoint|FileAttributes.Offline))!=0){error="Файл недоступен локально или является ссылкой";return;}
            if(info.Length==0){error="Пустой файл";return;}
            stage="открытие ETL (EventLogReader)";
            using var r=new EventLogReader(new EventLogQuery(path,PathType.FilePath));
            Read(()=>{
                var e=r.ReadEvent();
                if(e==null)return null;
                using(e){
                    stage="поставщик";
                    string name=e.ProviderName??"";
                    if(name!=(nd?NC:PM))return new Row(name,null,()=>"");
                    stage="время ETL";
                    var time=e.TimeCreated?.ToUniversalTime();
                    if(!Within(time))return new Row(name,time,()=>"");
                    stage="событие ETL → XML";
                    string value=e.ToXml();
                    return new Row(name,time,()=>value);
                }
            });
        }catch(FileNotFoundException e){Fault(e);error="Файл отсутствует";}
        catch(UnauthorizedAccessException e){Fault(e);error="Нет доступа к файлу";}
        catch(Exception e){Fault(e);error="Не удалось открыть или завершить чтение";}
    }
    bool Within(DateTime? t)=>t.HasValue && t.Value>=spec.Start && t.Value<=(spec.Until??spec.Start.AddSeconds(10));
    internal void Read(Func<Row?> next){
        var timer=Stopwatch.StartNew();
        while(true){
            if(total>=1000000||timer.Elapsed.TotalSeconds>=90){limited=true;error="Остановлено по защитному лимиту 1 млн событий или 90 с";break;}
            stage="чтение события ETL";
            Row? row;
            try{row=next();}
            catch(Exception e){
                if(stage=="чтение события ETL"){Fault(e);error=$"Ошибка чтения события {total+1}";break;}
                total++;Fault(e);continue;
            }
            if(row==null){complete=true;break;}
            total++;
            if(row.Provider!=(nd?NC:PM))continue;
            providers++;
            if(!Within(row.Time))continue;
            inWindow++;
            try{
                stage="разбор XML";
                var fields=XElement.Parse(row.Xml()).Descendants().Where(y=>y.Name.LocalName=="Data" && y.Attribute("Name")!=null)
                   .ToDictionary(y=>(string)y.Attribute("Name")!,y=>y.Value);
                comp=(uint)Num(fields.GetValueOrDefault("ComponentId"));
                packet=Num(fields.GetValueOrDefault("PktGroupId")??fields.GetValueOrDefault("PacketGroupId"));
                edgeId=(uint)Num(fields.GetValueOrDefault("EdgeId"));
                why=(uint)Num(fields.GetValueOrDefault("DropReason"));
                drop=why!=0;
                if(!fields.TryGetValue(nd?"Fragment":"Payload",out var hex))continue;
                stage="преобразование HEX";
                byte[] b=Convert.FromHexString(hex);
                frames++;
                stage=nd?"разбор кадра NDISCAP":"разбор кадра PktMon";
                if(nd){
                    uint.TryParse(fields.GetValueOrDefault("MiniportIfIndex"),out uint idx);
                    if(idx!=spec.Adapter){badIf++;continue;}
                    Ndis(b,spec.Port,idx,row.Time!.Value);
                }else Accept(b,spec.Remote,spec.Target,spec.Port,0,0,0,row.Time!.Value);
            }catch(Exception ex){Fault(ex);}
        }
    }
    internal string Describe(){
        var s=new StringBuilder(nd?"n.etl · NDISCAP":"p.etl · PktMon");
        s.AppendLine().AppendLine($"Прочитано {total} · конец файла {(complete?"достигнут":"не подтверждён")} · поставщик {providers} · в окне {inWindow} · кадров {frames}");
        if(total>=20000)s.AppendLine("Достигнут порог старой версии. При отсутствии более ранней ошибки строка 78 завершала чтение здесь.");
        else if(complete)s.AppendLine("Старый порог 20 000 не достигнут.");
        if(error!="")s.AppendLine(error);
        foreach(var f in failures)s.AppendLine(f);
        if(bad>failures.Count)s.AppendLine($"Дополнительно ошибок {bad-failures.Count}");
        if(nd)s.AppendLine($"Другой или неизвестный IF · {badIf} · отброшено по формату или заголовку {unparsed}");
        else s.AppendLine($"Формат неизвестен или заголовок неполный · {unparsed}");
        if(overflow)s.AppendLine("Лимит сопоставления 50 000 наблюдений");
        s.AppendLine($"По цели и портам · вход {samples.Count(x=>x.Back)} · выход {samples.Count(x=>!x.Back)}");
        if(!complete||bad!=0||overflow||limited){s.AppendLine("чтение неполное · RST не оценён");s.AppendLine("Чтение неполное или с ошибками. ACK не оценён.");return s.ToString();}
        if(providers==0||inWindow==0||frames==0){
            s.AppendLine(providers==0?"События поставщика отсутствуют":inWindow==0?"Не совпало окно времени":"В окне нет нужного поля с кадром");return s.ToString();
        }
        var locals=samples.Select(x=>x.Local).Distinct().ToArray();
        if(locals.Length!=1){s.AppendLine("Нет однозначного соединения, ACK не оценён");return s.ToString();}
        local=locals[0];
        var ordered=samples.OrderBy(x=>x.Time).ToArray();
        var reset=ordered.FirstOrDefault(x=>(x.Flags&4)!=0);
        s.AppendLine(reset==null?"RST не наблюдался":$"RST виден · UTC {reset.Time:O} · {(reset.Back?"к Windows":"от Windows")}");
        seg=ordered.FirstOrDefault(x=>x.Back && x.Len>0 && (x.Flags&6)==0);
        if(seg==null){s.AppendLine("Ответ с данными не найден. ACK не оценён.");return s.ToString();}
        uint end=unchecked(seg.Seq+(uint)seg.Len);
        ack=ordered.FirstOrDefault(x=>!x.Back && x.Time>seg.Time && (reset==null||x.Time<reset.Time) && (x.Flags&22)==16 && unchecked((int)(x.Ack-end))>=0);
        s.AppendLine($"Первый ответ UTC {seg.Time:HH:mm:ss.fffffff} · SEQ [{seg.Seq},{end}) · LEN {seg.Len}");
        s.AppendLine(ack==null?"Покрывающий ACK не найден":$"ACK {ack.Ack} · UTC {ack.Time:HH:mm:ss.fffffff} · покрытие да");
        return s.ToString();
    }
}
