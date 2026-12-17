# Builds and renders the PowerProc icon: a leaning prompt tile (>_) and a gold magnifier whose
# dark lens shows a glowing activity pulse. Run through tools/New-Icon.ps1, or directly:
#   blender --background --factory-startup --python tools/icon.blend.py -- out.png 1024 160
import bpy, bmesh, math, sys
from mathutils import Vector

argv = sys.argv[sys.argv.index("--") + 1:] if "--" in sys.argv else []
OUT = argv[0] if argv else "icon.png"
RES = int(argv[1]) if len(argv) > 1 else 1024
SAMPLES = int(argv[2]) if len(argv) > 2 else 128

bpy.ops.wm.read_factory_settings(use_empty=True)
scene = bpy.context.scene

def hexcol(h, a=1.0):
    h = h.lstrip('#')
    c = [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    lin = [x / 12.92 if x <= 0.04045 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
    return (*lin, a)

def principled(name, color, metallic=0.0, rough=0.4, coat=0.0, emit=None, emit_strength=0.0, alpha=1.0):
    m = bpy.data.materials.new(name)
    m.use_nodes = True
    b = m.node_tree.nodes["Principled BSDF"]
    b.inputs["Base Color"].default_value = hexcol(color)
    b.inputs["Metallic"].default_value = metallic
    b.inputs["Roughness"].default_value = rough
    b.inputs["Coat Weight"].default_value = coat
    b.inputs["Coat Roughness"].default_value = 0.05
    if emit:
        b.inputs["Emission Color"].default_value = hexcol(emit)
        b.inputs["Emission Strength"].default_value = emit_strength
    b.inputs["Alpha"].default_value = alpha
    return m, b

SKEW = 0.22  # x shift per unit of y, like the leaning PowerShell tile
OFF = Vector((-0.3, 0.45, 0))

def sk(x, y):
    return Vector((x + SKEW * y, y, 0)) + OFF

# ---------- tile ----------
me = bpy.data.meshes.new("tile")
bm = bmesh.new()
W, H, RC = 1.72, 1.55, 0.42
outline = []
for cx, cy, a0 in ((W - RC, -H + RC, -90), (W - RC, H - RC, 0), (-W + RC, H - RC, 90), (-W + RC, -H + RC, 180)):
    for i in range(15):
        a = math.radians(a0 + 90 * i / 14)
        outline.append(sk(cx + RC * math.cos(a), cy + RC * math.sin(a)))
vs = [bm.verts.new(p) for p in outline]
bm.faces.new(vs)
f = bm.faces[:]
r = bmesh.ops.extrude_face_region(bm, geom=f)
top = [v for v in r["geom"] if isinstance(v, bmesh.types.BMVert)]
bmesh.ops.translate(bm, verts=top, vec=(0, 0, 0.32))
bmesh.ops.recalc_face_normals(bm, faces=bm.faces[:])
bm.to_mesh(me)
bm.free()
tile = bpy.data.objects.new("tile", me)
bpy.context.collection.objects.link(tile)
bev = tile.modifiers.new("bev", 'BEVEL')
bev.width = 0.09
bev.segments = 6
bev.limit_method = 'ANGLE'
bev.angle_limit = math.radians(50)
for p in me.polygons:
    p.use_smooth = True

tm = bpy.data.materials.new("tile")
tm.use_nodes = True
nt = tm.node_tree
b = nt.nodes["Principled BSDF"]
b.inputs["Roughness"].default_value = 0.32
b.inputs["Coat Weight"].default_value = 0.6
b.inputs["Coat Roughness"].default_value = 0.06
tc = nt.nodes.new("ShaderNodeTexCoord")
sep = nt.nodes.new("ShaderNodeSeparateXYZ")
mix = nt.nodes.new("ShaderNodeMath"); mix.operation = 'MULTIPLY_ADD'
mix.inputs[1].default_value = 0.35
ramp = nt.nodes.new("ShaderNodeValToRGB")
ramp.color_ramp.elements[0].position = 0.15
ramp.color_ramp.elements[0].color = hexcol("#101a52")
ramp.color_ramp.elements[1].position = 1.2
ramp.color_ramp.elements[1].color = hexcol("#3d5afe")
nt.links.new(tc.outputs["Generated"], sep.inputs[0])
nt.links.new(sep.outputs["X"], mix.inputs[0])
nt.links.new(sep.outputs["Y"], mix.inputs[2])
nt.links.new(mix.outputs[0], ramp.inputs[0])
nt.links.new(ramp.outputs[0], b.inputs["Base Color"])
tile.data.materials.append(tm)

# ---------- prompt glyph: chevron + underscore as rounded tubes ----------
def tube(name, pts, radius, mat, z):
    cu = bpy.data.curves.new(name, 'CURVE')
    cu.dimensions = '3D'
    cu.bevel_depth = radius
    cu.bevel_resolution = 8
    cu.use_fill_caps = True
    sp = cu.splines.new('POLY')
    sp.points.add(len(pts) - 1)
    for p, (x, y) in zip(sp.points, pts):
        p.co = (x, y, z, 1)
    o = bpy.data.objects.new(name, cu)
    bpy.context.collection.objects.link(o)
    o.data.materials.append(mat)
    return o

glyph_mat, _ = principled("glyph", "#f4f7ff", rough=0.25, coat=0.3, emit="#ffffff", emit_strength=0.35)
Z_TOP = 0.32 + 0.05
chev = [sk(-1.2, 0.8), sk(-0.3, 0.12), sk(-1.2, -0.56)]
tube("chevron", [(v.x, v.y) for v in chev], 0.19, glyph_mat, Z_TOP + 0.08)
und = [sk(-0.12, -0.62), sk(0.5, -0.62)]
tube("underscore", [(v.x, v.y) for v in und], 0.19, glyph_mat, Z_TOP + 0.08)

# ---------- magnifier ----------
LC = Vector((1.3, -0.95, 0))
LZ = 0.95
R = 0.92
gold, _ = principled("gold", "#ffb020", metallic=1.0, rough=0.22)
bpy.ops.mesh.primitive_torus_add(major_radius=R, minor_radius=0.17, major_segments=96, minor_segments=32,
                                 location=(LC.x, LC.y, LZ))
ring = bpy.context.active_object
ring.data.materials.append(gold)
bpy.ops.object.shade_smooth()

glass, gb = principled("glass", "#04121c", rough=0.04, coat=1.0)
gb.inputs["Specular IOR Level"].default_value = 0.8
bpy.ops.mesh.primitive_cylinder_add(radius=R - 0.02, depth=0.08, vertices=96, location=(LC.x, LC.y, LZ - 0.02))
disc = bpy.context.active_object
disc.data.materials.append(glass)
bpy.ops.object.shade_smooth()

pulse_mat, _ = principled("pulse", "#7dff6a", emit="#7dff6a", emit_strength=4.0)
pts = [(-0.66, 0.0), (-0.3, 0.0), (-0.16, 0.3), (0.0, -0.42), (0.17, 0.5), (0.31, 0.0), (0.66, 0.0)]
tube("pulse", [(LC.x + x, LC.y + y) for x, y in pts], 0.085, pulse_mat, LZ + 0.06)

# handle along the lower-right diagonal
d = Vector((1, -1, 0)).normalized()
hdark, _ = principled("handle", "#5a6378", metallic=0.6, rough=0.3, coat=0.5)
L = 1.05
start = R + 0.12
c = LC + d * (start + L / 2)
bpy.ops.mesh.primitive_cylinder_add(radius=0.2, depth=L, vertices=48, location=(c.x, c.y, LZ))
h = bpy.context.active_object
h.rotation_euler = (0, math.radians(90), math.atan2(d.y, d.x))
h.data.materials.append(hdark)
bv = h.modifiers.new("bev", 'BEVEL'); bv.width = 0.06; bv.segments = 5
bpy.ops.object.shade_smooth()
c2 = LC + d * (R + 0.08)
bpy.ops.mesh.primitive_cylinder_add(radius=0.15, depth=0.24, vertices=48, location=(c2.x, c2.y, LZ))
col = bpy.context.active_object
col.rotation_euler = (0, math.radians(90), math.atan2(d.y, d.x))
col.data.materials.append(gold)
bpy.ops.object.shade_smooth()

# ---------- shadow catcher ----------

# ---------- lights ----------
def area(name, loc, energy, size, color="#ffffff"):
    ld = bpy.data.lights.new(name, 'AREA')
    ld.energy = energy
    ld.size = size
    ld.color = hexcol(color)[:3]
    o = bpy.data.objects.new(name, ld)
    o.location = loc
    bpy.context.collection.objects.link(o)
    o.rotation_euler = (Vector((0, 0, 0)) - Vector(loc)).to_track_quat('-Z', 'Y').to_euler()
    return o

area("key", (-5, 5, 9), 1500, 5)
area("fill", (6, -2, 6), 350, 6, "#cfe0ff")
area("rim", (2, 7, 3), 500, 4, "#ffe2b0")

world = bpy.data.worlds.new("w")
scene.world = world
world.use_nodes = True
world.node_tree.nodes["Background"].inputs[0].default_value = hexcol("#9aa6c4")
world.node_tree.nodes["Background"].inputs[1].default_value = 0.35

# ---------- camera ----------
cam_d = bpy.data.cameras.new("cam")
cam_d.type = 'ORTHO'
cam_d.ortho_scale = 5.45
cam = bpy.data.objects.new("cam", cam_d)
bpy.context.collection.objects.link(cam)
center = Vector((0.3, -0.2, 0.3))
tilt = math.radians(14)
cam.location = center + Vector((0, -math.sin(tilt), math.cos(tilt))) * 20
cam.rotation_euler = (tilt, 0, 0)
scene.camera = cam

# ---------- render ----------
scene.render.engine = 'CYCLES'
scene.cycles.device = 'CPU'
scene.cycles.samples = SAMPLES
scene.cycles.use_denoising = True
scene.render.film_transparent = True
scene.render.resolution_x = scene.render.resolution_y = RES
scene.render.resolution_percentage = 100
scene.render.image_settings.file_format = 'PNG'
scene.render.image_settings.color_mode = 'RGBA'
scene.view_settings.view_transform = 'Standard'
scene.view_settings.look = 'None'
scene.render.filepath = OUT
bpy.ops.render.render(write_still=True)
