"""
Own view for a website nobody has described (semester 8): `python -m adf.protect`.

Own view needs to know things about an application that a person had to write down: where one signs in, which column says whose a row is, what is meant
to be public. This finds them out by trying, on copies of the application filled with invented people, whose passwords are known because they were
invented here. The real site is not touched, and nothing it finds is taken on trust: at the end the finished protection stands in front of one more
copy, and is attacked.

  site.py    how to start a copy of the application with a database of our choice
  pages.py   which addresses there are: from its pages, its JavaScript, its API description, its access log
  learn.py   what each of them does, and the settings that follow
  check.py   the settings on trial: what an honest visitor notices, and what gets out

WHEN IN DOUBT IT HIDES. What cannot be decided becomes a question with the answer "no" until a person says otherwise. A wrong "no" shows somebody invented
data where the real one was meant to be seen; a wrong "yes" would be a leak.

WHAT IT NEEDS: the program, its database (SQLite, PostgreSQL or MariaDB), and the right to start copies. It is not for a site one does not run.
"""
