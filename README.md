# Repository Coverage

[Full report](https://htmlpreview.github.io/?https://github.com/nolze/msoffcrypto-tool/blob/python-coverage-comment-action-data/htmlcov/index.html)

| Name                                               |    Stmts |     Miss |   Cover |   Missing |
|--------------------------------------------------- | -------: | -------: | ------: | --------: |
| msoffcrypto/\_\_init\_\_.py                        |       24 |        1 |     96% |        78 |
| msoffcrypto/exceptions/\_\_init\_\_.py             |       10 |        0 |    100% |           |
| msoffcrypto/format/\_\_init\_\_.py                 |        0 |        0 |    100% |           |
| msoffcrypto/format/base.py                         |       14 |        4 |     71% |10, 14, 18, 22 |
| msoffcrypto/format/common.py                       |       42 |        1 |     98% |        49 |
| msoffcrypto/format/doc97.py                        |      231 |       30 |     87% |252-260, 311-312, 326-337, 360, 421, 427, 439-440, 447, 456-470, 480 |
| msoffcrypto/format/ooxml.py                        |      172 |       22 |     87% |23, 36-38, 79, 90, 108, 122, 148-152, 188, 201-202, 207, 258, 260, 272, 322, 341, 348, 369 |
| msoffcrypto/format/ppt97.py                        |      370 |       11 |     97% |113, 230, 232, 256, 387, 452, 456, 500, 615, 774-775 |
| msoffcrypto/format/xls97.py                        |      166 |       20 |     88% |381-389, 477, 482, 489, 499, 509, 518-530, 552-555, 609, 621 |
| msoffcrypto/method/\_\_init\_\_.py                 |        0 |        0 |    100% |           |
| msoffcrypto/method/container/\_\_init\_\_.py       |        0 |        0 |    100% |           |
| msoffcrypto/method/container/ecma376\_encrypted.py |      342 |       26 |     92% |209, 231, 234, 245, 278, 348, 508, 532, 580, 585, 590, 600, 606-625, 652 |
| msoffcrypto/method/ecma376\_agile.py               |      255 |       15 |     94% |96-101, 161, 170, 506-507, 509, 512, 518, 522-523, 533-537 |
| msoffcrypto/method/ecma376\_common.py              |       14 |        0 |    100% |           |
| msoffcrypto/method/ecma376\_extensible.py          |        3 |        1 |     67% |         3 |
| msoffcrypto/method/ecma376\_standard.py            |       55 |        1 |     98% |        17 |
| msoffcrypto/method/rc4.py                          |       52 |       15 |     71% |14-15, 47, 77-97 |
| msoffcrypto/method/rc4\_cryptoapi.py               |       48 |        4 |     92% |14-15, 32, 40 |
| msoffcrypto/method/xor\_obfuscation.py             |      120 |       10 |     92% |36, 287-301, 311 |
| **TOTAL**                                          | **1918** |  **161** | **92%** |           |


## Setup coverage badge

Below are examples of the badges you can use in your main branch `README` file.

### Direct image

[![Coverage badge](https://raw.githubusercontent.com/nolze/msoffcrypto-tool/python-coverage-comment-action-data/badge.svg)](https://htmlpreview.github.io/?https://github.com/nolze/msoffcrypto-tool/blob/python-coverage-comment-action-data/htmlcov/index.html)

This is the one to use if your repository is private or if you don't want to customize anything.

### [Shields.io](https://shields.io) Json Endpoint

[![Coverage badge](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/nolze/msoffcrypto-tool/python-coverage-comment-action-data/endpoint.json)](https://htmlpreview.github.io/?https://github.com/nolze/msoffcrypto-tool/blob/python-coverage-comment-action-data/htmlcov/index.html)

Using this one will allow you to [customize](https://shields.io/endpoint) the look of your badge.
It won't work with private repositories. It won't be refreshed more than once per five minutes.

### [Shields.io](https://shields.io) Dynamic Badge

[![Coverage badge](https://img.shields.io/badge/dynamic/json?color=brightgreen&label=coverage&query=%24.message&url=https%3A%2F%2Fraw.githubusercontent.com%2Fnolze%2Fmsoffcrypto-tool%2Fpython-coverage-comment-action-data%2Fendpoint.json)](https://htmlpreview.github.io/?https://github.com/nolze/msoffcrypto-tool/blob/python-coverage-comment-action-data/htmlcov/index.html)

This one will always be the same color. It won't work for private repos. I'm not even sure why we included it.

## What is that?

This branch is part of the
[python-coverage-comment-action](https://github.com/marketplace/actions/python-coverage-comment)
GitHub Action. All the files in this branch are automatically generated and may be
overwritten at any moment.