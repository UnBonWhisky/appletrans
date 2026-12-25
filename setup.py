#!/usr/bin/env python
# -*- coding: utf-8 -*-
import os.path
import re

from setuptools import setup, find_packages
from setuptools.command.install import install as _install
from setuptools.command.develop import develop as _develop

HERE = os.path.dirname(os.path.abspath(__file__))


def _fetch_langid_models(dest):
    """Download the language-id model data into *dest* at install time.

    Loads the fetcher straight from the source tree (the package may not be on
    sys.path yet) and verifies each file's SHA-256. A failure here (e.g. no
    network during install) is reported but not fatal: the data is fetched
    lazily on first use instead.
    """
    import importlib.util
    try:
        spec = importlib.util.spec_from_file_location(
            "_appletrans_langid_fetch",
            os.path.join(HERE, "appletrans", "_langid_fetch.py"),
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        mod.download_models(dest, log=lambda m: print(m))
    except Exception as exc:  # noqa: BLE001 - never break the install over this
        print("appletrans: could not fetch language-id model data now (%s);" % exc)
        print("appletrans: it will be downloaded on first use instead.")


class install(_install):
    def run(self):
        _install.run(self)
        dest = os.path.join(self.install_lib, "appletrans", "_langid_data")
        _fetch_langid_models(dest)


class develop(_develop):
    def run(self):
        _develop.run(self)
        _fetch_langid_models(os.path.join(HERE, "appletrans", "_langid_data"))


def get_file(*paths):
    path = os.path.join(*paths)
    try:
        with open(path, 'rb') as f:
            return f.read().decode('utf8')
    except IOError:
        pass


def get_version():
    init_py = get_file(os.path.dirname(__file__), 'appletrans', '__init__.py')
    pattern = r"{0}\W*=\W*'([^']+)'".format('__version__')
    version, = re.findall(pattern, init_py)
    return version


def get_description():
    init_py = get_file(os.path.dirname(__file__), 'appletrans', '__init__.py')
    pattern = r'"""(.*?)"""'
    description, = re.findall(pattern, init_py, re.DOTALL)
    return description


def get_readme():
    return get_file(os.path.dirname(__file__), 'README.rst')


def install():
    setup(
        name='appletrans',
        version=get_version(),
        description=get_description(),
        long_description=get_readme(),
        license='MIT',
        url='https://github.com/UnBonWhisky/appletrans',
        classifiers=['Development Status :: 3 - Alpha',
                     'Intended Audience :: Developers',
                     'License :: OSI Approved :: MIT License',
                     'Operating System :: OS Independent',
                     'Framework :: AsyncIO',
                     'Topic :: Text Processing :: Linguistic',
                     'Programming Language :: Python :: 3',
                     'Programming Language :: Python :: 3.8',
                     'Programming Language :: Python :: 3.9',
                     'Programming Language :: Python :: 3.10',
                     'Programming Language :: Python :: 3.11',
                     'Programming Language :: Python :: 3.12'],
        packages=find_packages(exclude=['docs', 'tests']),
        # The language-id model data is NOT bundled; it is downloaded at install
        # time (see the install/develop commands) and verified by SHA-256.
        cmdclass={'install': install, 'develop': develop},
        keywords='apple translate translator async',
        install_requires=[
            'httpx[http2]>=0.24',
        ],
        extras_require={
            'socks': ['httpx[socks]'],
            'test': ['pytest'],
        },
        python_requires='>=3.8',
        entry_points={
            'console_scripts': [
                'appletrans=appletrans.translate:main',
                'appletrans-fetch-langid=appletrans._langid_fetch:ensure_models',
            ],
        }
    )


if __name__ == "__main__":
    install()
