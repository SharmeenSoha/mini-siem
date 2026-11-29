-- 1. Overview: what kinds of SSH events are there?
SELECT event, COUNT(*) AS events
FROM auth_events
GROUP BY event
ORDER BY events DESC;

-- 2. Which IPs failed to log in the most? (brute force candidates)
SELECT src_ip,
       COUNT(*)                 AS failures,
       COUNT(DISTINCT username) AS accounts_tried,
       MIN(ts)                  AS first_seen,
       MAX(ts)                  AS last_seen
FROM auth_events
WHERE event = 'failed_password'
GROUP BY src_ip
ORDER BY failures DESC
LIMIT 10;

-- 3. Which IPs tried the most different accounts? (password spraying candidates)
SELECT src_ip,
       COUNT(DISTINCT username) AS accounts_tried,
       COUNT(*)                 AS failures
FROM auth_events
WHERE event = 'failed_password'
GROUP BY src_ip
HAVING accounts_tried >= 5
ORDER BY accounts_tried DESC;

-- 4. DANGER: IPs that failed many times and then logged in successfully
SELECT a.src_ip, a.username, a.ts AS login_time, a.auth_method,
       (SELECT COUNT(*) FROM auth_events f
         WHERE f.src_ip = a.src_ip AND f.event = 'failed_password' AND f.ts <= a.ts) AS failures_before
FROM auth_events a
WHERE a.event = 'accepted'
  AND failures_before >= 10;

-- 5. Web: which IPs got the most 'not found' (404) responses? (scanner candidates)
SELECT src_ip, COUNT(*) AS not_found, user_agent
FROM web_events
WHERE status = 404
GROUP BY src_ip
HAVING not_found >= 10
ORDER BY not_found DESC;

-- 6. Web: requests whose decoded query contains suspicious text
SELECT src_ip, ts, method, path, query
FROM web_events
WHERE query LIKE '%UNION%SELECT%'
   OR query LIKE '%<script>%'
   OR query LIKE '%../%'
   OR path  LIKE '%../%'
LIMIT 10;

-- 7. The answer sheet: what attacks were actually hidden in the logs?
SELECT attack_type, COUNT(*) AS attacks
FROM labels
GROUP BY attack_type
ORDER BY attacks DESC;
