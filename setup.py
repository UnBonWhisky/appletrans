#!/usr/bin/env python
# -*- coding: utf-8 -*-
import os.path
import re

from setuptools import setup, find_packages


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
            ],
        }
    )


if __name__ == "__main__":
    install()
