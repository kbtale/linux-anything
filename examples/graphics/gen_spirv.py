import struct
import sys

MAGIC = 0x07230203
VERSION = 0x00010000

OP_EXT_INST_IMPORT = 11
OP_MEMORY_MODEL = 14
OP_ENTRY_POINT = 15
OP_EXECUTION_MODE = 16
OP_CAPABILITY = 17
OP_TYPE_VOID = 19
OP_TYPE_BOOL = 20
OP_TYPE_INT = 21
OP_TYPE_FLOAT = 22
OP_TYPE_VECTOR = 23
OP_TYPE_RUNTIME_ARRAY = 29
OP_TYPE_STRUCT = 30
OP_TYPE_POINTER = 32
OP_TYPE_FUNCTION = 33
OP_CONSTANT = 43
OP_CONSTANT_COMPOSITE = 44
OP_FUNCTION = 54
OP_FUNCTION_END = 56
OP_VARIABLE = 59
OP_LOAD = 61
OP_STORE = 62
OP_ACCESS_CHAIN = 65
OP_DECORATE = 71
OP_MEMBER_DECORATE = 72
OP_COMPOSITE_CONSTRUCT = 80
OP_COMPOSITE_EXTRACT = 81
OP_EXT_INST = 12
OP_FMUL = 133
OP_FADD = 129
OP_FSUB = 131
OP_FDIV = 136
OP_F_ORD_LESS_THAN = 184
OP_SELECT = 169
OP_LABEL = 248
OP_RETURN = 253

CAP_SHADER = 1
ADDR_LOGICAL = 0
MEM_GLSL450 = 1

EM_VERTEX = 0
EM_FRAGMENT = 4
EM_GLCOMPUTE = 5

MODE_ORIGIN_UPPER_LEFT = 7
MODE_LOCAL_SIZE = 17

SC_INPUT = 1
SC_UNIFORM = 2
SC_OUTPUT = 3
SC_FUNCTION = 7

DEC_BLOCK = 2
DEC_BUFFER_BLOCK = 3
DEC_ARRAY_STRIDE = 6
DEC_BUILTIN = 11
DEC_LOCATION = 30
DEC_BINDING = 33
DEC_DESCRIPTOR_SET = 34
DEC_OFFSET = 35

BI_POSITION = 0
BI_FRAG_COORD = 15
BI_GLOBAL_INVOCATION_ID = 28
BI_VERTEX_INDEX = 42

GLSL_FCLAMP = 43

def enc_str(s):
    b = s.encode("utf-8") + b"\x00"
    while len(b) % 4 != 0:
        b += b"\x00"
    return list(struct.unpack("<" + "I" * (len(b) // 4), b))

def fbits(x):
    return struct.unpack("<I", struct.pack("<f", float(x)))[0]

class Builder:
    def __init__(self):
        self.next_id = 1
        self.caps = []
        self.exts = []
        self.mem = []
        self.entries = []
        self.modes = []
        self.decs = []
        self.types = []
        self.body = []

    def nid(self):
        i = self.next_id
        self.next_id += 1
        return i

    def ins(self, target, op, *words):
        target.append(((len(words) + 1) << 16) | op)
        target.extend(words)

    def build(self):
        header = [MAGIC, VERSION, 0, self.next_id, 0]
        return header + self.caps + self.exts + self.mem + self.entries + self.modes + self.decs + self.types + self.body

def build_vert():
    b = Builder()
    b.ins(b.caps, OP_CAPABILITY, CAP_SHADER)
    b.ins(b.mem, OP_MEMORY_MODEL, ADDR_LOGICAL, MEM_GLSL450)
    t_void = b.nid(); b.ins(b.types, OP_TYPE_VOID, t_void)
    t_fn = b.nid(); b.ins(b.types, OP_TYPE_FUNCTION, t_fn, t_void)
    t_int = b.nid(); b.ins(b.types, OP_TYPE_INT, t_int, 32, 1)
    t_bool = b.nid(); b.ins(b.types, OP_TYPE_BOOL, t_bool)
    t_float = b.nid(); b.ins(b.types, OP_TYPE_FLOAT, t_float, 32)
    t_vec4 = b.nid(); b.ins(b.types, OP_TYPE_VECTOR, t_vec4, t_float, 4)
    p_in_int = b.nid(); b.ins(b.types, OP_TYPE_POINTER, p_in_int, SC_INPUT, t_int)
    p_out_vec4 = b.nid(); b.ins(b.types, OP_TYPE_POINTER, p_out_vec4, SC_OUTPUT, t_vec4)
    v_vid = b.nid(); b.ins(b.types, OP_VARIABLE, p_in_int, v_vid, SC_INPUT)
    v_pos = b.nid(); b.ins(b.types, OP_VARIABLE, p_out_vec4, v_pos, SC_OUTPUT)
    c_1 = b.nid(); b.ins(b.types, OP_CONSTANT, t_int, c_1, 1)
    c_2 = b.nid(); b.ins(b.types, OP_CONSTANT, t_int, c_2, 2)
    c_m1 = b.nid(); b.ins(b.types, OP_CONSTANT, t_float, c_m1, fbits(-1.0))
    c_3 = b.nid(); b.ins(b.types, OP_CONSTANT, t_float, c_3, fbits(3.0))
    c_0 = b.nid(); b.ins(b.types, OP_CONSTANT, t_float, c_0, fbits(0.0))
    c_p1 = b.nid(); b.ins(b.types, OP_CONSTANT, t_float, c_p1, fbits(1.0))
    b.ins(b.decs, OP_DECORATE, v_vid, DEC_BUILTIN, BI_VERTEX_INDEX)
    b.ins(b.decs, OP_DECORATE, v_pos, DEC_BUILTIN, BI_POSITION)
    fn = b.nid()
    b.ins(b.entries, OP_ENTRY_POINT, EM_VERTEX, fn, *enc_str("main"), v_vid, v_pos)
    b.ins(b.body, OP_FUNCTION, t_void, fn, 0, t_fn)
    lbl = b.nid(); b.ins(b.body, OP_LABEL, lbl)
    vid = b.nid(); b.ins(b.body, OP_LOAD, t_int, vid, v_vid)
    is1 = b.nid(); b.ins(b.body, 170, t_bool, is1, vid, c_1)
    is2 = b.nid(); b.ins(b.body, 170, t_bool, is2, vid, c_2)
    px = b.nid(); b.ins(b.body, OP_SELECT, t_float, px, is1, c_3, c_m1)
    py = b.nid(); b.ins(b.body, OP_SELECT, t_float, py, is2, c_3, c_m1)
    pos = b.nid(); b.ins(b.body, OP_COMPOSITE_CONSTRUCT, t_vec4, pos, px, py, c_0, c_p1)
    b.ins(b.body, OP_STORE, v_pos, pos)
    b.ins(b.body, OP_RETURN)
    b.ins(b.body, OP_FUNCTION_END)
    return b.build()

def build_frag(y_flip=False):
    b = Builder()
    b.ins(b.caps, OP_CAPABILITY, CAP_SHADER)
    glsl = b.nid(); b.ins(b.exts, OP_EXT_INST_IMPORT, glsl, *enc_str("GLSL.std.450"))
    b.ins(b.mem, OP_MEMORY_MODEL, ADDR_LOGICAL, MEM_GLSL450)
    t_void = b.nid(); b.ins(b.types, OP_TYPE_VOID, t_void)
    t_fn = b.nid(); b.ins(b.types, OP_TYPE_FUNCTION, t_fn, t_void)
    t_bool = b.nid(); b.ins(b.types, OP_TYPE_BOOL, t_bool)
    t_float = b.nid(); b.ins(b.types, OP_TYPE_FLOAT, t_float, 32)
    t_vec4 = b.nid(); b.ins(b.types, OP_TYPE_VECTOR, t_vec4, t_float, 4)
    p_in_vec4 = b.nid(); b.ins(b.types, OP_TYPE_POINTER, p_in_vec4, SC_INPUT, t_vec4)
    p_out_vec4 = b.nid(); b.ins(b.types, OP_TYPE_POINTER, p_out_vec4, SC_OUTPUT, t_vec4)
    v_fc = b.nid(); b.ins(b.types, OP_VARIABLE, p_in_vec4, v_fc, SC_INPUT)
    v_col = b.nid(); b.ins(b.types, OP_VARIABLE, p_out_vec4, v_col, SC_OUTPUT)
    b.ins(b.decs, OP_DECORATE, v_fc, DEC_BUILTIN, BI_FRAG_COORD)
    b.ins(b.decs, OP_DECORATE, v_col, DEC_LOCATION, 0)
    def cf(val):
        cid = b.nid(); b.ins(b.types, OP_CONSTANT, t_float, cid, fbits(val)); return cid
    c_0 = cf(0.0); c_1 = cf(1.0); c_half = cf(0.5); c_64 = cf(64.0)
    c_255 = cf(255.0); c_32 = cf(32.0); c_96 = cf(96.0)
    c_tb = cf(224.0 / 255.0); c_tg = cf(128.0 / 255.0)
    c_br = cf(224.0 / 255.0); c_bb = cf(48.0 / 255.0)
    fn = b.nid()
    b.ins(b.entries, OP_ENTRY_POINT, EM_FRAGMENT, fn, *enc_str("main"), v_fc, v_col)
    b.ins(b.modes, OP_EXECUTION_MODE, fn, MODE_ORIGIN_UPPER_LEFT)
    b.ins(b.body, OP_FUNCTION, t_void, fn, 0, t_fn)
    lbl = b.nid(); b.ins(b.body, OP_LABEL, lbl)
    fc = b.nid(); b.ins(b.body, OP_LOAD, t_vec4, fc, v_fc)
    fx = b.nid(); b.ins(b.body, OP_COMPOSITE_EXTRACT, t_float, fx, fc, 0)
    fy = b.nid(); b.ins(b.body, OP_COMPOSITE_EXTRACT, t_float, fy, fc, 1)
    ux = b.nid(); b.ins(b.body, OP_FDIV, t_float, ux, fx, c_64)
    u = b.nid(); b.ins(b.body, OP_EXT_INST, t_float, u, glsl, GLSL_FCLAMP, ux, c_0, c_1)
    vy = b.nid(); b.ins(b.body, OP_FDIV, t_float, vy, fy, c_64)
    vc = b.nid(); b.ins(b.body, OP_EXT_INST, t_float, vc, glsl, GLSL_FCLAMP, vy, c_0, c_1)
    if y_flip:
        v = b.nid(); b.ins(b.body, OP_FSUB, t_float, v, c_1, vc)
    else:
        v = vc
    is_top = b.nid(); b.ins(b.body, OP_F_ORD_LESS_THAN, t_bool, is_top, v, c_half)
    u96 = b.nid(); b.ins(b.body, OP_FMUL, t_float, u96, u, c_96)
    tr_num = b.nid(); b.ins(b.body, OP_FADD, t_float, tr_num, c_32, u96)
    tr = b.nid(); b.ins(b.body, OP_FDIV, t_float, tr, tr_num, c_255)
    u64 = b.nid(); b.ins(b.body, OP_FMUL, t_float, u64, u, c_64)
    bg_num = b.nid(); b.ins(b.body, OP_FADD, t_float, bg_num, c_96, u64)
    bg = b.nid(); b.ins(b.body, OP_FDIV, t_float, bg, bg_num, c_255)
    top_col = b.nid(); b.ins(b.body, OP_COMPOSITE_CONSTRUCT, t_vec4, top_col, tr, c_tg, c_tb, c_1)
    bot_col = b.nid(); b.ins(b.body, OP_COMPOSITE_CONSTRUCT, t_vec4, bot_col, c_br, bg, c_bb, c_1)
    t_bvec4 = b.nid(); b.ins(b.types, OP_TYPE_VECTOR, t_bvec4, t_bool, 4)
    b4 = b.nid(); b.ins(b.body, OP_COMPOSITE_CONSTRUCT, t_bvec4, b4, is_top, is_top, is_top, is_top)
    out = b.nid(); b.ins(b.body, OP_SELECT, t_vec4, out, b4, top_col, bot_col)
    b.ins(b.body, OP_STORE, v_col, out)
    b.ins(b.body, OP_RETURN)
    b.ins(b.body, OP_FUNCTION_END)
    return b.build()

def build_comp(bias=1.0):
    b = Builder()
    b.ins(b.caps, OP_CAPABILITY, CAP_SHADER)
    b.ins(b.mem, OP_MEMORY_MODEL, ADDR_LOGICAL, MEM_GLSL450)
    t_void = b.nid(); b.ins(b.types, OP_TYPE_VOID, t_void)
    t_fn = b.nid(); b.ins(b.types, OP_TYPE_FUNCTION, t_fn, t_void)
    t_uint = b.nid(); b.ins(b.types, OP_TYPE_INT, t_uint, 32, 0)
    t_uvec3 = b.nid(); b.ins(b.types, OP_TYPE_VECTOR, t_uvec3, t_uint, 3)
    t_float = b.nid(); b.ins(b.types, OP_TYPE_FLOAT, t_float, 32)
    t_rra = b.nid(); b.ins(b.types, OP_TYPE_RUNTIME_ARRAY, t_rra, t_float)
    t_buf = b.nid(); b.ins(b.types, OP_TYPE_STRUCT, t_buf, t_rra)
    b.ins(b.decs, OP_DECORATE, t_rra, DEC_ARRAY_STRIDE, 4)
    b.ins(b.decs, OP_DECORATE, t_buf, DEC_BUFFER_BLOCK)
    b.ins(b.decs, OP_MEMBER_DECORATE, t_buf, 0, DEC_OFFSET, 0)
    p_u_buf = b.nid(); b.ins(b.types, OP_TYPE_POINTER, p_u_buf, SC_UNIFORM, t_buf)
    p_u_f = b.nid(); b.ins(b.types, OP_TYPE_POINTER, p_u_f, SC_UNIFORM, t_float)
    p_in_uvec3 = b.nid(); b.ins(b.types, OP_TYPE_POINTER, p_in_uvec3, SC_INPUT, t_uvec3)
    v_in = b.nid(); b.ins(b.types, OP_VARIABLE, p_u_buf, v_in, SC_UNIFORM)
    v_out = b.nid(); b.ins(b.types, OP_VARIABLE, p_u_buf, v_out, SC_UNIFORM)
    v_gid = b.nid(); b.ins(b.types, OP_VARIABLE, p_in_uvec3, v_gid, SC_INPUT)
    b.ins(b.decs, OP_DECORATE, v_in, DEC_DESCRIPTOR_SET, 0)
    b.ins(b.decs, OP_DECORATE, v_in, DEC_BINDING, 0)
    b.ins(b.decs, OP_DECORATE, v_out, DEC_DESCRIPTOR_SET, 0)
    b.ins(b.decs, OP_DECORATE, v_out, DEC_BINDING, 1)
    b.ins(b.decs, OP_DECORATE, v_gid, DEC_BUILTIN, BI_GLOBAL_INVOCATION_ID)
    c_0 = b.nid(); b.ins(b.types, OP_CONSTANT, t_uint, c_0, 0)
    c_scale = b.nid(); b.ins(b.types, OP_CONSTANT, t_float, c_scale, fbits(2.5))
    c_bias = b.nid(); b.ins(b.types, OP_CONSTANT, t_float, c_bias, fbits(bias))
    fn = b.nid()
    b.ins(b.entries, OP_ENTRY_POINT, EM_GLCOMPUTE, fn, *enc_str("main"), v_gid)
    b.ins(b.modes, OP_EXECUTION_MODE, fn, MODE_LOCAL_SIZE, 16, 1, 1)
    b.ins(b.body, OP_FUNCTION, t_void, fn, 0, t_fn)
    lbl = b.nid(); b.ins(b.body, OP_LABEL, lbl)
    gid = b.nid(); b.ins(b.body, OP_LOAD, t_uvec3, gid, v_gid)
    idx = b.nid(); b.ins(b.body, OP_COMPOSITE_EXTRACT, t_uint, idx, gid, 0)
    pi = b.nid(); b.ins(b.body, OP_ACCESS_CHAIN, p_u_f, pi, v_in, c_0, idx)
    val = b.nid(); b.ins(b.body, OP_LOAD, t_float, val, pi)
    mul = b.nid(); b.ins(b.body, OP_FMUL, t_float, mul, val, c_scale)
    res = b.nid(); b.ins(b.body, OP_FADD, t_float, res, mul, c_bias)
    po = b.nid(); b.ins(b.body, OP_ACCESS_CHAIN, p_u_f, po, v_out, c_0, idx)
    b.ins(b.body, OP_STORE, po, res)
    b.ins(b.body, OP_RETURN)
    b.ins(b.body, OP_FUNCTION_END)
    return b.build()

def emit_arr(name, words):
    lines = [f"static const uint32_t {name}[] = {{"]
    for i in range(0, len(words), 8):
        chunk = ", ".join(f"0x{w:08x}u" for w in words[i:i+8])
        lines.append(f"    {chunk},")
    lines.append("};")
    return "\n".join(lines)

def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "spirv_shaders.h"
    parts = [
        "#ifndef SPIRV_SHADERS_H",
        "#define SPIRV_SHADERS_H",
        "#include <stdint.h>",
        emit_arr("SPIRV_VERT_FULLSCREEN", build_vert()),
        emit_arr("SPIRV_FRAG_GOOD", build_frag(False)),
        emit_arr("SPIRV_FRAG_BAD_YFLIP", build_frag(True)),
        emit_arr("SPIRV_COMP_GOOD", build_comp(1.0)),
        emit_arr("SPIRV_COMP_BAD", build_comp(9.0)),
        "#endif",
        "",
    ]
    with open(out, "w", encoding="utf-8") as f:
        f.write("\n".join(parts))

if __name__ == "__main__":
    main()
