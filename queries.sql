-- 作業展示用的 SQL 查詢範例（在 DBeaver 執行）
select * from py_menu order by id;                               -- 菜單與庫存
select id, who, total, pay, st from py_orders order by id desc;   -- 最新訂單
select pay as 付款方式, count(*) as 訂單數, sum(total) as 金額   -- 付款方式統計
  from py_orders where st <> 3 group by pay;
select i->>'name' as 餐點, sum((i->>'qty')::int) as 銷量         -- 餐點銷量排行
  from py_orders, jsonb_array_elements(items) i
  where st <> 3 group by 1 order by 2 desc;
select to_char(to_timestamp(t/1000), 'YYYY-MM-DD') as 日期,       -- 每日營業額
       sum(total) as 營業額 from py_orders where st <> 3 group by 1 order by 1;
