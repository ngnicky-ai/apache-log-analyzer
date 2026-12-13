namespace ApacheLogAnalyzer.Models;

public enum TimeRangeMode
{
    All,
    LastNDays,
    DateRange
}

public enum ReferenceDateMode
{
    Today,
    LogLatest
}

public sealed class LogTimeFilter
{
    public TimeRangeMode RangeMode { get; set; } = TimeRangeMode.All;
    public ReferenceDateMode ReferenceMode { get; set; } = ReferenceDateMode.LogLatest;
    public int DaysAgo { get; set; } = 5;
    public DateTime? StartDate { get; set; }
    public DateTime? EndDate { get; set; }

    public HashSet<DayOfWeek> AllowedDays { get; set; } =
    [
        DayOfWeek.Monday,
        DayOfWeek.Tuesday,
        DayOfWeek.Wednesday,
        DayOfWeek.Thursday,
        DayOfWeek.Friday,
        DayOfWeek.Saturday,
        DayOfWeek.Sunday
    ];

    public bool HasDayRestriction => AllowedDays.Count < 7;
    public bool IsActive => RangeMode != TimeRangeMode.All || HasDayRestriction;

    public List<ApacheLogEntry> Apply(IReadOnlyList<ApacheLogEntry> source, out string summaryText)
    {
        if (!IsActive || source.Count == 0)
        {
            summaryText = "전체 기간 · 모든 요일";
            return source.ToList();
        }

        DateTimeOffset? rangeStart = null;
        DateTimeOffset? rangeEnd = null;
        var parts = new List<string>();

        if (RangeMode == TimeRangeMode.LastNDays)
        {
            int days = Math.Max(1, DaysAgo);
            DateTimeOffset anchor;

            if (ReferenceMode == ReferenceDateMode.Today)
            {
                anchor = DateTimeOffset.Now;
                parts.Add($"오늘 기준 최근 {days}일");
            }
            else
            {
                var latest = source.Where(e => e.Timestamp != default).Select(e => e.Timestamp).DefaultIfEmpty(DateTimeOffset.Now).Max();
                anchor = latest;
                parts.Add($"로그 최신일({latest:MM-dd}) 기준 {days}일");
            }

            rangeStart = anchor.AddDays(-days);
            rangeEnd = anchor.AddMinutes(1);
        }
        else if (RangeMode == TimeRangeMode.DateRange)
        {
            if (StartDate.HasValue)
                rangeStart = new DateTimeOffset(StartDate.Value.Date, TimeZoneInfo.Local.GetUtcOffset(StartDate.Value.Date));
            if (EndDate.HasValue)
                rangeEnd = new DateTimeOffset(EndDate.Value.Date.AddDays(1).AddTicks(-1), TimeZoneInfo.Local.GetUtcOffset(EndDate.Value.Date));

            var sText = StartDate?.ToString("yyyy-MM-dd") ?? "처음";
            var eText = EndDate?.ToString("yyyy-MM-dd") ?? "끝";
            parts.Add($"{sText} ~ {eText}");
        }
        else
        {
            parts.Add("전체 기간");
        }

        if (HasDayRestriction)
        {
            if (AllowedDays.Count == 0)
            {
                parts.Add("선택된 요일 없음");
            }
            else
            {
                var ordered = new[]
                {
                    DayOfWeek.Monday, DayOfWeek.Tuesday, DayOfWeek.Wednesday,
                    DayOfWeek.Thursday, DayOfWeek.Friday, DayOfWeek.Saturday, DayOfWeek.Sunday
                };
                var dayNames = ordered.Where(d => AllowedDays.Contains(d)).Select(KoreanDayShort);
                parts.Add($"요일: {string.Join(",", dayNames)}");
            }
        }

        summaryText = string.Join(" · ", parts);

        var filtered = new List<ApacheLogEntry>(source.Count);
        foreach (var entry in source)
        {
            if (entry.Timestamp == default)
                continue;

            // Compare using log's local calendar date/day-of-week as written in the Apache log
            if (rangeStart.HasValue && entry.Timestamp < rangeStart.Value)
                continue;
            if (rangeEnd.HasValue && entry.Timestamp > rangeEnd.Value)
                continue;
            if (HasDayRestriction && !AllowedDays.Contains(entry.Timestamp.DayOfWeek))
                continue;

            filtered.Add(entry);
        }

        return filtered;
    }

    public static string KoreanDayShort(DayOfWeek d) => d switch
    {
        DayOfWeek.Monday => "월",
        DayOfWeek.Tuesday => "화",
        DayOfWeek.Wednesday => "수",
        DayOfWeek.Thursday => "목",
        DayOfWeek.Friday => "금",
        DayOfWeek.Saturday => "토",
        DayOfWeek.Sunday => "일",
        _ => ""
    };

    public LogTimeFilter Clone() => new()
    {
        RangeMode = RangeMode,
        ReferenceMode = ReferenceMode,
        DaysAgo = DaysAgo,
        StartDate = StartDate,
        EndDate = EndDate,
        AllowedDays = [.. AllowedDays]
    };
}
