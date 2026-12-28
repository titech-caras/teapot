"""Marks on instructions, which stay with them while passes edit the code.

A mark is a line in the comments table. gtirb-rewriting moves the entries of this table with their instructions
through inserts and splits, drops them with deleted or replaced bytes, and makes none for inserted code. A mark is
a tag, or a tag, ":" and a value. Each user has a tag of its own, and sees and removes only that.
"""
import gtirb
from gtirb_rewriting import _auxdata_offsetmap


def _is_mark(line, tag):
    return line == tag or line.startswith(tag + ":")


def add_marks(module, marks):
    """marks: (block, displacement, mark) for each"""
    comments = _auxdata_offsetmap.comments.get_or_insert(module)
    for block, displacement, mark in marks:
        key = gtirb.Offset(block, displacement)
        existing = comments.get(key, "")
        comments[key] = existing + ("\n" if existing else "") + mark


def mark_instructions(module, blocks, decoder, tag, *, numbered=False):
    """Mark every instruction of the blocks, numbered: with TAG:0, TAG:1 and so on in the order of the blocks."""
    def marks():
        number = 0
        for block in blocks:
            displacement = 0
            for instruction in decoder.get_instructions(block):
                yield block, displacement, f"{tag}:{number}" if numbered else tag
                number += 1
                displacement += instruction.size
    add_marks(module, marks())


def marks_at(module, block, displacement, tag):
    """The marks with this tag at one place."""
    comments = _auxdata_offsetmap.comments.get(module)
    value = comments.get(gtirb.Offset(block, displacement), "") if comments else ""
    return [line for line in value.split("\n") if _is_mark(line, tag)]


def marked_instructions(module, tag, section=None):
    """(block, displacement, marks) for every code block with marks of this tag, in the given section or anywhere."""
    comments = _auxdata_offsetmap.comments.get(module)
    for key, value in tuple(comments.items()) if comments else ():
        block = key.element_id
        marks = [line for line in value.split("\n") if _is_mark(line, tag)]
        if marks and isinstance(block, gtirb.CodeBlock) and (section is None or block.section is section):
            yield block, key.displacement, marks


def remove_marks(module, tag):
    """Remove the marks with this tag. Other comments stay; a table without any is dropped."""
    comments = _auxdata_offsetmap.comments.get(module)
    if comments is None:
        return
    for key, value in tuple(comments.items()):
        lines = value.split("\n")
        rest = [line for line in lines if not _is_mark(line, tag)]
        if len(rest) == len(lines):
            continue
        if rest:
            comments[key] = "\n".join(rest)
        else:
            del comments[key]
    # OffsetMapping retains empty per-block maps after deleting offsets.
    # split_block tests the whole table's truth value at every anchor; an
    # empty table with many retained blocks makes those tests quadratic.
    for block in tuple(comments.node_keys()):
        if not comments[block]:
            del comments[block]
    if not comments:
        module.aux_data.pop("comments", None)
