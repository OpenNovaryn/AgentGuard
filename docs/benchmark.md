# Synthetic benchmark

After installing the project, run `python benchmarks/scan.py --files 500 --trials 3`
from the checkout. The script creates 500 short temporary text files, 50 of
which contain a synthetic password marker, performs a warm-up, then reports
median throughput, peak traced Python allocations, precision and recall
against known file/rule labels. The script does not run the contents.

A local Windows run on Python 3.13.14 measured 0.8308 s median (601.8 files/s)
and 1,152,638 bytes peak traced Python allocations. It found all 50 expected
markers with no extra alerts on this corpus (precision and recall 1.0).
These results are not representative of other rule families, real repos,
operating system memory use, or the maximum sustainable throughput.
