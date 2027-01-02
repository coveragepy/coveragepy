# Coverage.py

Code coverage measurement for Python.

[![Trans rights are human rights](doc/media/trans-rights.svg)](https://transequality.org)

[![Stand with Ukraine](doc/media/stand-with-ukraine.svg)](https://vshymanskyy.github.io/StandWithUkraine)

------------------------------------------------------------------------

 [![PyPI status](https://img.shields.io/pypi/v/coverage)](https://pypi.org/project/coverage/) [![License](https://img.shields.io/pypi/l/coverage.svg)](https://github.com/coveragepy/coveragepy/blob/main/LICENSE.txt) [![Python versions supported](https://img.shields.io/pypi/pyversions/coverage.svg?logo=python&logoColor=FBE072)](https://pypi.org/project/coverage/)\
 [![Test suite status](https://github.com/coveragepy/coveragepy/actions/workflows/testsuite.yml/badge.svg?branch=main&event=push)](https://github.com/coveragepy/coveragepy/actions/workflows/testsuite.yml) [![Quality check status](https://github.com/coveragepy/coveragepy/actions/workflows/quality.yml/badge.svg?branch=main&event=push)](https://github.com/coveragepy/coveragepy/actions/workflows/quality.yml) [![Documentation](https://readthedocs.org/projects/coverage/badge/?version=latest&style=flat)](https://coverage.readthedocs.io/) [![Coverage reports](https://img.shields.io/endpoint?url=https://gist.githubusercontent.com/nedbat/8c6980f77988a327348f9b02bbaf67f5/raw/metacov.json)](https://coveragepy.github.io/metacov-reports/latest.html)\
 [![Sponsor me on GitHub](https://img.shields.io/badge/%E2%9D%A4-Sponsor%20me-brightgreen?style=flat&logo=GitHub)](https://github.com/sponsors/coveragepy) [![GitHub stars](https://img.shields.io/github/stars/coveragepy/coveragepy.svg?logo=github&style=flat)](https://github.com/coveragepy/coveragepy/stargazers) [![coveragepy on Mastodon](https://img.shields.io/badge/dynamic/json?style=flat&labelColor=450657&logo=mastodon&logoColor=ffffff&label=@coveragepy&query=followers_count&url=https%3A%2F%2Fhachyderm.io%2Fapi%2Fv1%2Faccounts%2Flookup%3Facct=coveragepy)](https://hachyderm.io/@coveragepy) [![nedbat on Mastodon](https://img.shields.io/badge/dynamic/json?style=flat&labelColor=450657&logo=mastodon&logoColor=ffffff&label=@nedbat&query=followers_count&url=https%3A%2F%2Fhachyderm.io%2Fapi%2Fv1%2Faccounts%2Flookup%3Facct=nedbat)](https://hachyderm.io/@nedbat)

Coverage.py measures code coverage, typically during test execution. It uses the code analysis tools and tracing hooks provided in the Python standard library to determine which lines are executable, and which have been executed.

Coverage.py runs on these versions of Python:

- Python 3.11 through 3.16.0a3, including free-threading.
- PyPy3 version 3.11.

Documentation is on [Read the Docs](https://coverage.readthedocs.io/). Code repository and issue tracker are on [GitHub](https://github.com/coveragepy/coveragepy).

## Getting Started

To run `coverage` on your test suite, see the [Quick Start section](https://coverage.readthedocs.io/#quick-start) of the docs.

## Change History

The complete history of changes is on the [change history page](https://coverage.readthedocs.io/en/latest/changes.html).

## Code of Conduct

Everyone participating in the coverage.py project is expected to treat other people with respect and to follow the guidelines articulated in the [Python Community Code of Conduct](https://www.python.org/psf/codeofconduct/).

## Contributing

The [Contributing section](https://coverage.readthedocs.io/en/latest/contributing.html) of the docs has full details about contributing to coverage.py, but importantly:

- Communicate concisely.
- Check for pull requests in progress.
- Include tests but don't over-mock.
- Describe user-visible changes in a scriv changelog fragment.

## License

Licensed under the [Apache 2.0 License](http://www.apache.org/licenses/LICENSE-2.0). For details, see [NOTICE.txt](https://github.com/coveragepy/coveragepy/blob/main/NOTICE.txt).
