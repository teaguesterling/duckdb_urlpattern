# Group web log requests by route

Use this when each URL holds an id, and you want counts and timings for each route and not for each URL.

## Install

```sql
INSTALL urlpattern FROM community;
LOAD urlpattern;
```

## Make the input

```bash
cat > access.csv <<'CSV'
url,status,ms
https://shop.example/users/17,200,12
https://shop.example/users/42,200,18
https://shop.example/users/42/orders/900,200,40
https://shop.example/users/7/orders/901,500,310
https://shop.example/products/blue-mug,200,9
https://shop.example/health,200,1
CSV
```

## Query

```sql
CREATE TABLE routes (route VARCHAR, pattern VARCHAR);
INSERT INTO routes VALUES
  ('user',    'https://shop.example/users/:id'),
  ('order',   'https://shop.example/users/:id/orders/:order_id'),
  ('product', 'https://shop.example/products/:slug');

SELECT coalesce(r.route, '(no route)') AS route,
       count(*) AS requests,
       count(*) FILTER (WHERE a.status >= 500) AS errors,
       median(a.ms) AS median_ms
FROM read_csv('access.csv') a
LEFT JOIN routes r ON urlpattern_test(r.pattern, a.url)
GROUP BY ALL
ORDER BY requests DESC, route;

SELECT urlpattern_extract('https://shop.example/users/:id/orders/:order_id', url, 'id') AS user_id,
       urlpattern_extract('https://shop.example/users/:id/orders/:order_id', url, 'order_id') AS order_id,
       status
FROM read_csv('access.csv')
WHERE urlpattern_test('https://shop.example/users/:id/orders/:order_id', url)
ORDER BY order_id;
```

## Output

```text
┌────────────┬──────────┬────────┬───────────┐
│   route    │ requests │ errors │ median_ms │
├────────────┼──────────┼────────┼───────────┤
│ order      │ 2        │ 1      │ 175.0     │
│ user       │ 2        │ 0      │ 15.0      │
│ (no route) │ 1        │ 0      │ 1.0       │
│ product    │ 1        │ 0      │ 9.0       │
└────────────┴──────────┴────────┴───────────┘
┌─────────┬──────────┬────────┐
│ user_id │ order_id │ status │
├─────────┼──────────┼────────┤
│ 42      │ 900      │ 200    │
│ 7       │ 901      │ 500    │
└─────────┴──────────┴────────┘
```

## Notes and limits

- `:name` matches one path segment. `/users/:id` does not match `/users/42/orders/900`.
- A URL that matches two patterns is counted in both routes. Keep the patterns separate, or rank them.
- The patterns name the protocol and host. An `http://` URL does not match an `https://` pattern.

Combines with: None.

Tested on DuckDB 2.0.1, urlpattern 0.4.3 (community build).
