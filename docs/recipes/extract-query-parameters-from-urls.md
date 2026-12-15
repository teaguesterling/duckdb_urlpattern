# Extract query parameters from a URL column

Use this to turn tracking or search parameters into columns.

## Install

```sql
INSTALL urlpattern FROM community;
LOAD urlpattern;
```

## Make the input

```bash
cat > visits.csv <<'CSV'
url
https://shop.example/search?q=blue%20mug&utm_source=mail&page=2
https://shop.example/search?q=caf%C3%A9+table
https://shop.example/?utm_source=ads&tag=a&tag=b
https://shop.example/about
CSV
```

## Query

```sql
SELECT url_pathname(url) AS path,
       url_search_param(url, 'q') AS q,
       url_search_param(url, 'utm_source') AS source,
       url_search_param(url, 'page')::INTEGER AS page,
       url_search_param(url, 'tag') AS tag
FROM read_csv('visits.csv');

-- Every value of a repeated parameter.
SELECT url_decode(split_part(pair, '=', 2)) AS tag
FROM (SELECT unnest(string_split(ltrim(url_search(url), '?'), '&')) AS pair
      FROM read_csv('visits.csv'))
WHERE split_part(pair, '=', 1) = 'tag';

SELECT url_search_params('https://shop.example/search?q=mug&page=2') AS params;
```

## Output

```text
┌─────────┬────────────┬────────┬──────┬──────┐
│  path   │     q      │ source │ page │ tag  │
├─────────┼────────────┼────────┼──────┼──────┤
│ /search │ blue mug   │ mail   │ 2    │ NULL │
│ /search │ café table │ NULL   │ NULL │ NULL │
│ /       │ NULL       │ ads    │ NULL │ a    │
│ /about  │ NULL       │ NULL   │ NULL │ NULL │
└─────────┴────────────┴────────┴──────┴──────┘
┌─────┐
│ tag │
├─────┤
│ a   │
│ b   │
└─────┘
┌─────────────────┐
│     params      │
├─────────────────┤
│ {q=mug, page=2} │
└─────────────────┘
```

## Notes and limits

- `url_search_param` returns `NULL` when the parameter is absent. For a repeated parameter it returns the first value.
- `url_search_param` decodes `%20`, `+` and UTF-8 sequences.
- `url_search_params` returns a map. On urlpattern 0.4.3 it fails with a DuckDB internal error when a name repeats, so use it only for URLs with no repeated name.
- `url_search` returns the raw query string. The second query splits it, which keeps every value.

Combines with: None.

Tested on DuckDB 2.0.1, urlpattern 0.4.3 (community build).
