"""Three independent jobs. Run only inside a fresh, synthetic fixture directory."""
from time import perf_counter_ns
start = perf_counter_ns()
import csv
import io
import json
import sys
from collections import Counter
from pathlib import Path
from zipfile import ZipFile

def orders():
    with ZipFile("orders.zip") as z:
        for name in z.namelist():
            yield next(csv.DictReader(io.StringIO(z.read(name).decode("ascii"))))

def save(name, headings, rows):
    with open(name + ".csv", "x", encoding="utf-8-sig", newline="") as out:
        writer = csv.writer(out)
        writer.writerow(headings)
        writer.writerows(rows)

def summary():
    counts, amounts = Counter(), Counter()
    for row in orders():
        counts[row["channel"]] += 1
        amounts[row["channel"]] += int(row["paid"])
    rows = [(k, counts[k], amounts[k]) for k in sorted(counts)]
    rows.append(("合计", counts.total(), amounts.total()))
    save("订单汇总", ["渠道", "订单数", "实收金额（元）"], rows)
    return dict(orders=counts.total(), cny=amounts.total())

def missing():
    from PIL import Image
    gaps = []
    with open("inventory.csv", encoding="ascii") as inv, ZipFile("images.zip") as z:
        for item in csv.DictReader(inv):
            name = item["sku"] + ".png"
            try:
                with z.open(name) as file, Image.open(file) as im:
                    im.verify()
            except KeyError:
                gaps.append((item["sku"], name))
    save("缺图清单", ["商品编号", "缺少的主图"], gaps)
    return dict(missing=len(gaps))

def stock():
    sold = Counter(row["sku"] for row in orders())
    rows = []
    with open("inventory.csv", encoding="ascii") as inv:
        for item in csv.DictReader(inv):
            sku = item["sku"]
            left = int(item["initial"]) - sold[sku]
            if left < 10:
                rows.append((sku, left, 10-left))
    save("补货清单", ["商品编号", "剩余库存", "补至10件需采购"], rows)
    return dict(low=len(rows))

result = {"orders": summary, "images": missing, "stock": stock}[sys.argv[1]]()
print(json.dumps(dict(start=start, end=perf_counter_ns(), metrics=result)))
